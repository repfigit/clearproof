"""Real PostgreSQL 18 integration tests for Sprint 2:
- N-of-M root quorum publication + disagreement halt WORM audit on live PostgreSQL
- Continuous sanctions delta re-screening with auto_revoke on real enrolled credentials + WORM audit.
"""

from __future__ import annotations

import os
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from eth_account import Account

from src.auth.principal import Principal
from src.protocol.credential import PilotCredential
from src.protocol.enrollment import EnrollmentConsent
from src.protocol.root_quorum import (
    QuorumAttestedRoot,
    QuorumDisagreementError,
    RootQuorumPolicy,
    sign_operator_attestation,
)
from src.protocol.root_snapshot import RootAuthority, RootSnapshot
from src.services.enrollment import EnrollmentService
from src.services.quorum_roots import QuorumPublishRequest, QuorumRootService
from src.services.sanctions_rescreening import SanctionsRescreeningService, SanctionsRescreenRequest
from src.storage.database import Database
from src.storage.keyring import KeyRing, KeyVersion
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


async def test_sprint2_pg_quorum_and_sanctions_rescreening(pg_db):
    cipher = RecordCipher(KeyRing(KeyVersion("v1", bytes.fromhex("b" * 64), 0)))
    now = int(time.time())
    tenant = f"s2-tenant-{now % 100000}"
    chain_id = 11155111
    registry = "0x" + "1" * 40
    principal = Principal(
        tenant_id=tenant,
        actor_id="s2-admin",
        roles=(
            "tenant:admin",
            "credential:issue",
            "credential:revoke",
            "evidence:read",
            "evidence:decrypt",
        ),
        issuer_dids=("did:web:issuer.example",),
    )

    # 1. 2-of-3 Root Quorum: disagreement halts + logs WORM, then consensus rev 1 publishes + logs WORM
    keys = [Ed25519PrivateKey.from_private_bytes(bytes([20 + i]) * 32) for i in range(3)]
    policy = RootQuorumPolicy(
        tenant_id=tenant,
        chain_id=chain_id,
        registry_address=registry,
        kind="sanctions-root",
        threshold=2,
        max_staleness_seconds=3600,
        authorities=tuple(
            RootAuthority(
                tenant_id=tenant,
                chain_id=chain_id,
                registry_address=registry,
                kinds=("sanctions-root",),
                public_key=k.public_key().public_bytes_raw().hex(),
                not_before=now - 100,
                not_after=now + 3600,
            )
            for k in keys
        ),
    )
    snap_a = RootSnapshot(
        tenant_id=tenant,
        chain_id=chain_id,
        registry_address=registry,
        kind="sanctions-root",
        revision=1,
        root="10001",
        tree_depth=20,
        source_digest="a" * 64,
        issued_at=now - 10,
        expires_at=now + 3600,
        key_id=policy.authorities[0].key_id,
    )
    snap_b = snap_a.model_copy(update={"root": "20002"})
    cand_a = QuorumAttestedRoot(
        snapshot=snap_a,
        attestations=(
            sign_operator_attestation(snap_a, keys[0], signed_at=now),
            sign_operator_attestation(snap_a, keys[1], signed_at=now),
        ),
    )
    cand_b = QuorumAttestedRoot(
        snapshot=snap_b,
        attestations=(
            sign_operator_attestation(snap_b, keys[0], signed_at=now),
            sign_operator_attestation(snap_b, keys[2], signed_at=now),
        ),
    )
    q_svc = QuorumRootService(pg_db, cipher, principal, policy)
    with pytest.raises(QuorumDisagreementError):
        await q_svc.publish(QuorumPublishRequest(candidates=(cand_a, cand_b), idempotency_key="pg-q-halt"), now=now)
    # Durable halt persists across requests until explicitly cleared by an admin.
    with pytest.raises(QuorumDisagreementError, match="halted"):
        await q_svc.publish(QuorumPublishRequest(candidates=(cand_a,), idempotency_key="pg-q-while-halted"), now=now)
    await q_svc.clear_halt(now=now)
    pub = await q_svc.publish(QuorumPublishRequest(candidates=(cand_a,), idempotency_key="pg-q-1"), now=now)
    assert pub["status"] == "published" and pub["revision"] == 1

    # 2. Enroll 2 wallets, then delta rescreen sanctions wallet #1 with auto_revoke=True
    acct_bad = Account.from_key(bytes([91]) * 32)
    acct_ok = Account.from_key(bytes([92]) * 32)
    enroll_svc = EnrollmentService(pg_db, cipher, principal, chain_id=chain_id, registry_address=registry)
    for idx, (acct, nonce) in enumerate([(acct_bad, "1" * 64), (acct_ok, "2" * 64)], start=1):
        cred = PilotCredential(
            tenant_id=tenant,
            issuer_did="did:web:issuer.example",
            subject_wallet=acct.address.lower(),
            holder_commitment=str(1000 + idx),
            jurisdiction="US",
            kyc_tier=3,
            sanctions_clear=True,
            issued_at=now - 10,
            expires_at=now + 3600,
            credential_nonce=nonce,
        )
        consent = EnrollmentConsent(
            credential=cred,
            chain_id=chain_id,
            registry_address=registry,
            consent_expires_at=now + 300,
        )
        sig = acct.sign_message(consent.signing_message()).signature.hex()
        if not sig.startswith("0x"):
            sig = "0x" + sig
        await enroll_svc.enroll(consent, sig, idempotency_key=f"s2-enr-{idx}", now=now)

    rescreen_svc = SanctionsRescreeningService(pg_db, cipher, principal)
    report = await rescreen_svc.rescreen(
        SanctionsRescreenRequest(
            sanctions_addresses=(acct_bad.address.lower(),),
            sanctions_root="10001",
            auto_revoke=True,
            idempotency_key="pg-rs-1",
        ),
        now=now + 1,
    )
    assert report["scanned_credentials"] == 2
    assert report["hit_credential_ids"] == ["1" * 64]
    assert report["revoked_credential_ids"] == ["1" * 64]

    # Verify full contiguous WORM chain records halt + halt clear + publish + 2 enrollments + rescreen
    ledger = WormAuditLedger(pg_db, cipher, principal)
    ver = await ledger.verify_chain()
    assert ver["valid"] is True and ver["entry_count"] == 6
    entries = await ledger.list_entries()
    assert [e["event_type"] for e in entries] == [
        "root_quorum_disagreement_halt",
        "root_quorum_halt_cleared",
        "root_quorum_published",
        "credential_enrolled",
        "credential_enrolled",
        "sanctions_rescreen_completed",
    ]

    # 3. Resolved conflict does not re-halt; a NEW post-publication same-revision conflict halts atomically
    import httpx
    from fastapi import FastAPI

    from src.api.middleware.principal import TenantPrincipalDependency
    from src.api.routes import roots_quorum as quorum_route
    from src.storage.pilot import RecordConflict

    with pytest.raises(RecordConflict, match="already resolved"):
        await q_svc.publish(
            QuorumPublishRequest(candidates=(cand_b,), idempotency_key="pg-q-resolved-replay"), now=now + 2
        )

    snap_c = snap_a.model_copy(update={"root": "25005"})
    cand_c = QuorumAttestedRoot(
        snapshot=snap_c,
        attestations=(
            sign_operator_attestation(snap_c, keys[1], signed_at=now + 2),
            sign_operator_attestation(snap_c, keys[2], signed_at=now + 2),
        ),
    )
    with pytest.raises(QuorumDisagreementError, match="published revision"):
        await q_svc.publish(
            QuorumPublishRequest(candidates=(cand_c,), idempotency_key="pg-q-post-conflict"), now=now + 2
        )

    app = FastAPI()
    app.state.db = pg_db
    app.state.record_cipher = cipher
    app.state.root_quorum_policies = {(tenant, "sanctions-root"): policy}
    app.dependency_overrides[TenantPrincipalDependency] = lambda: principal
    app.dependency_overrides[quorum_route.pilot_quorum_limiter] = lambda: None
    app.include_router(quorum_route.router)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://synthetic.local") as client:
        status_halted = await client.get("/pilot/roots/quorum-status")
        assert status_halted.status_code == 200 and status_halted.json()["policies"][0]["halted"] is True

        clear_resp = await client.post(
            "/pilot/roots/quorum-clear-halt",
            json={"kind": "sanctions-root", "reason": "pg_e2e_verified"},
        )
        assert clear_resp.status_code == 200 and clear_resp.json()["status"] == "cleared"

        status_recovered = await client.get("/pilot/roots/quorum-status")
        assert status_recovered.status_code == 200 and status_recovered.json()["policies"][0]["halted"] is False

    # Next revision chains cleanly after HTTP clear-halt
    snap_rev2 = snap_a.model_copy(update={"revision": 2, "previous_digest": snap_a.digest, "root": "30003"})
    cand_rev2 = QuorumAttestedRoot(
        snapshot=snap_rev2,
        attestations=(
            sign_operator_attestation(snap_rev2, keys[0], signed_at=now + 3),
            sign_operator_attestation(snap_rev2, keys[1], signed_at=now + 3),
        ),
    )
    pub2 = await q_svc.publish(QuorumPublishRequest(candidates=(cand_rev2,), idempotency_key="pg-q-2"), now=now + 3)
    assert pub2["status"] == "published" and pub2["revision"] == 2
