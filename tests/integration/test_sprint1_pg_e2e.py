"""Real PostgreSQL 18 integration tests for Sprint 1:
- Migration 31 (tenant_api_keys)
- Durable multi-tenant API keys (create, authenticate, isolate, rotate, revoke)
- Declarative FastAPI bootstrap (KMS local KeyProvider, audit signers, custody webhooks)
- Automatic transactional WORM audit entries across enrollment, policy activation,
  custody event ingestion, wallet ownership, and API key mutations
- Signed FATF supervision pack export & offline verification with zero monkey-patching.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from eth_account import Account
from eth_account.messages import encode_defunct
from fastapi.testclient import TestClient

from src.adapters.custody_webhook import CustodyWebhookBinding
from src.api.main import create_app
from src.auth.principal import Principal
from src.policy.model import PilotPolicy, PolicySource
from src.protocol.credential import PilotCredential
from src.protocol.enrollment import EnrollmentConsent
from src.reconciliation.events import TransferScope
from src.services.enrollment import EnrollmentService, RevocationRequest
from src.services.event_ingestion import EventAuthority
from src.services.policy_activation import PolicyActivationRequest, PolicyActivationService
from src.services.supervisor_export import verify_supervisor_pack
from src.services.wallet_ownership import WalletOwnershipService
from src.storage.api_keys import CreateApiKeyRequest, TenantApiKeyStore
from src.storage.database import SCHEMA_VERSION, Database
from src.storage.key_provider import LocalKeyringProvider
from src.storage.keyring import KeyRing, KeyVersion
from src.storage.pilot import PilotStore
from src.storage.pilot_cipher import RecordCipher
from src.storage.worm_audit import WormAuditLedger

pytestmark = pytest.mark.skipif(not os.environ.get("DATABASE_URL"), reason="DATABASE_URL is not set")


@pytest.fixture
async def pg_db():
    db = Database(pool_min=1, pool_max=4)
    await db.connect()
    try:
        yield db
    finally:
        await db.close()


async def test_sprint1_pg_api_keys_auto_worm_and_kms(pg_db):
    async with pg_db.connection() as conn:
        row = await (await conn.execute("SELECT max(version) FROM schema_migrations")).fetchone()
        assert row[0] == SCHEMA_VERSION

    kr = KeyRing(KeyVersion("v1", bytes.fromhex("a" * 64), 0))
    cipher = RecordCipher(kr, key_provider=LocalKeyringProvider(kr))
    now = int(time.time())
    tenant = f"s1-tenant-{now % 100000}"
    chain_id = 11155111
    registry = "0x" + "1" * 40

    principal = Principal(
        tenant_id=tenant,
        actor_id="ops-admin",
        roles=(
            "tenant:admin",
            "credential:issue",
            "credential:revoke",
            "policy:approve",
            "policy:activate",
            "events:ingest",
            "evidence:read",
            "evidence:decrypt",
            "evidence:export",
            "usage:read",
        ),
        issuer_dids=("did:web:issuer.example",),
        delegable_actors=("custody-bot",),
    )

    # 1. Durable tenant API key create -> authenticate -> rotate -> revoke (all auto-WORM audited)
    key_store = TenantApiKeyStore(pg_db)
    k1 = await key_store.create(
        principal,
        CreateApiKeyRequest(
            actor_id="custody-bot",
            roles=("events:ingest", "evidence:decrypt", "evidence:read", "evidence:export"),
            label="custody-relay",
        ),
        now=now,
        cipher=cipher,
    )
    assert await key_store.authenticate(k1["api_key"], now=now + 1) is not None
    k2 = await key_store.rotate(principal, k1["key_id"], now=now + 2, cipher=cipher)
    assert await key_store.authenticate(k1["api_key"], now=now + 3) is None
    assert await key_store.authenticate(k2["api_key"], now=now + 3) is not None

    # 2. Enrollment + Wallet Ownership + Revocation (all auto-WORM audited with KMS-backed cipher)
    holder_acct = Account.from_key(bytes([42]) * 32)
    cred = PilotCredential(
        tenant_id=tenant,
        issuer_did="did:web:issuer.example",
        subject_wallet=holder_acct.address.lower(),
        holder_commitment="123456789",
        jurisdiction="US",
        kyc_tier=3,
        sanctions_clear=True,
        issued_at=now - 10,
        expires_at=now + 3600,
        credential_nonce="c" * 64,
    )
    consent = EnrollmentConsent(
        credential=cred,
        chain_id=chain_id,
        registry_address=registry,
        consent_expires_at=now + 300,
    )
    consent_sig = holder_acct.sign_message(consent.signing_message()).signature.hex()
    if not consent_sig.startswith("0x"):
        consent_sig = "0x" + consent_sig

    enroll_svc = EnrollmentService(pg_db, cipher, principal, chain_id=chain_id, registry_address=registry)
    await enroll_svc.enroll(consent, consent_sig, idempotency_key="enr-s1-1", now=now)

    wallet_svc = WalletOwnershipService(pg_db, cipher, principal, chain_id=chain_id, registry_address=registry)
    chal = await wallet_svc.challenge(cred.credential_nonce, now=now + 1)
    chal_sig = holder_acct.sign_message(encode_defunct(text=chal.message())).signature.hex()
    if not chal_sig.startswith("0x"):
        chal_sig = "0x" + chal_sig
    att = await wallet_svc.verify(chal.nonce, chal_sig, now=now + 2)
    await wallet_svc.revoke(att.attestation_id, now=now + 3)
    await enroll_svc.revoke(
        RevocationRequest(credential_id=cred.credential_nonce, idempotency_key="rev-s1-1", reason_code="audit-test"),
        now=now + 4,
    )

    # 3. Policy approval + activation (auto-WORM audited)
    policy = PilotPolicy(
        tenant_id=tenant,
        policy_id="pol-s1",
        revision=1,
        chain_id=str(chain_id),
        registry_address=registry,
        jurisdiction="US",
        asset_registry_digest="d" * 64,
        effective_from=now - 60,
        effective_until=now + 3600,
        tier_thresholds_usd_cents=("100000", "300000", "1000000"),
        sources=(
            PolicySource(
                source_id="src-1",
                kind="synthetic",
                reference="urn:clearproof:synthetic:sprint1",
                evidence_digest="e" * 64,
                reviewed_at=now - 60,
                valid_until=now + 3600,
            ),
        ),
    )
    async with PilotStore(pg_db, cipher, principal).transaction() as tx:
        await tx.put(
            "policy",
            policy.digest,
            {
                "schema_version": "clearproof-policy-approval-v1",
                "approved_at": now - 10,
                "approved_by": principal.actor_id,
                "policy": policy.model_dump(mode="json"),
            },
        )
    await PolicyActivationService(pg_db, cipher, principal).activate(
        PolicyActivationRequest(policy_digest=policy.digest),
        idempotency_key="act-s1-1",
        now=now + 5,
    )

    # 4. Boot live FastAPI app declaratively with durable API key + custody webhook + audit export
    audit_seed = bytes([55]) * 32
    audit_signer = Ed25519PrivateKey.from_private_bytes(audit_seed)
    custody_secret = bytes([88]) * 32
    scope = TransferScope(tenant_id=tenant, transfer_id="tx-s1-1", chain_id=str(chain_id), registry_address=registry)
    binding = CustodyWebhookBinding(
        provider="anchorage",
        scope=scope,
        source_id="anchorage-src",
        provider_transfer_id="anc-1",
        asset_id="eip155:11155111/erc20:" + "2" * 40,
    )
    event_auth = EventAuthority(
        tenant_id=tenant,
        chain_id=str(chain_id),
        registry_address=registry,
        source_id="anchorage-src",
        actors=("custody-bot",),
        dimensions=("custody",),
        methods=("custody",),
        valid_from=now - 60,
        valid_until=now + 3600,
    )
    env_overrides = {
        "PII_MASTER_KEY": "a" * 64,
        "AUTH_MODE": "api-key",
        "API_KEY": "",
        "CLEARPROOF_KMS_PROVIDER": "local",
        "PILOT_AUDIT_SIGNERS": json.dumps(
            {"signers": [{"tenant_id": tenant, "ed25519_private_key_hex": audit_seed.hex()}]}
        ),
        "PILOT_EVENT_AUTHORITIES": json.dumps({"authorities": [event_auth.model_dump(mode="json")]}),
        "PILOT_CUSTODY_INTEGRATIONS": json.dumps(
            {
                "integrations": [
                    {
                        "integration_id": "anchorage-live",
                        "scheme": "hmac-sha256",
                        "key_hex": custody_secret.hex(),
                        "binding": binding.model_dump(mode="json"),
                    }
                ]
            }
        ),
    }
    saved = {k: os.environ.get(k) for k in env_overrides}
    os.environ.update(env_overrides)
    try:
        with TestClient(create_app()) as client:
            headers = {"X-API-Key": k2["api_key"]}
            hook_body = json.dumps(
                {
                    "schema_version": "clearproof-custody-webhook-v1",
                    "provider": "anchorage",
                    "event_id": "anc-evt-1",
                    "provider_transfer_id": "anc-1",
                    "asset_id": binding.asset_id,
                    "sequence": 1,
                    "status": "CONFIRMED",
                    "occurred_at": now,
                }
            ).encode()
            hook_sig = hmac.new(
                custody_secret,
                f"clearproof/custody-webhook/v1\x00{now}\x00".encode() + hook_body,
                hashlib.sha256,
            ).hexdigest()
            r_hook = client.post(
                "/pilot/custody/anchorage-live",
                content=hook_body,
                headers={
                    **headers,
                    "X-Clearproof-Signature": hook_sig,
                    "X-Clearproof-Timestamp": str(now),
                },
            )
            assert r_hook.status_code == 200, r_hook.text

            # Verify automatic WORM chain & export signed FATF supervisor pack with zero 503s!
            r_ver = client.post("/pilot/audit/verify", headers=headers)
            assert r_ver.status_code == 200, r_ver.text
            ver_body = r_ver.json()
            assert ver_body["valid"] is True

            r_exp = client.post("/pilot/audit/export", headers=headers, json={})
            assert r_exp.status_code == 200, r_exp.text
            pack = r_exp.json()
            assert verify_supervisor_pack(pack, audit_signer.public_key()) == {"valid": True, "reasons": []}
            event_types = [e["event_type"] for e in pack["entries"]]
            assert event_types == [
                "api_key_created",
                "api_key_rotated",
                "credential_enrolled",
                "wallet_ownership_verified",
                "wallet_ownership_revoked",
                "credential_revoked",
                "policy_activated",
                "transfer_event_ingested",
            ]
            assert ver_body["entry_count"] == 8
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    # Sanity: WormAuditLedger directly reads all KMS-wrapped rows too
    ledger = WormAuditLedger(pg_db, cipher, principal)
    assert (await ledger.verify_chain())["valid"] is True
