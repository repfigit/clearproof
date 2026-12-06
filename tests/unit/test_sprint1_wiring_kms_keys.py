"""Unit tests for Sprint 1: Vault Transit KMS, RecordCipher KMS envelopes, durable API keys,
multi-key JWT rotation, custody webhook route, declarative runtime bootstrap, and lifespan wiring."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from src.adapters.custody_webhook import CustodyWebhookBinding, CustodyWebhookVerifier
from src.api.config import AuthConfig
from src.api.main import create_app
from src.api.middleware import auth as auth_mod
from src.api.middleware.principal import TenantPrincipalDependency
from src.api.routes import admin_api_keys as admin_keys_route
from src.api.routes import custody as custody_route
from src.api.runtime_bootstrap import (
    load_audit_checkpoint_signers,
    load_bilateral_endpoints,
    load_custody_integrations,
    load_declarative_bilateral_senders,
    load_declarative_runtimes,
)
from src.auth.principal import Principal
from src.protocol.bridges.trp_pilot import BilateralPeerAuthority, BilateralPeerTrustStore
from src.protocol.decision_attestation import DecisionAuthority
from src.reconciliation.events import TransferScope
from src.services.bilateral_transport import BilateralReceiverConfig, BilateralSenderConfig
from src.services.event_ingestion import EventAuthorityError
from src.services.trust_profile import OperatorRuntime
from src.storage.api_keys import (
    ApiKeyConflict,
    ApiKeyNotFound,
    ApiKeyScopeError,
    CreateApiKeyRequest,
    TenantApiKeyStore,
    hash_api_key,
)
from src.storage.key_provider import (
    KeyProviderError,
    LocalKeyringProvider,
    VaultTransitKeyProvider,
    WrappedDek,
    load_key_provider_from_env,
)
from src.storage.keyring import KeyRing, KeyVersion
from src.storage.pilot import PilotStore, RecordConflict
from src.storage.pilot_cipher import RecordCipher, RecordIntegrityError

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _keyring(*versions: tuple[str, bytes]) -> KeyRing:
    items = [KeyVersion(vid, raw, 0) for vid, raw in versions]
    return KeyRing(items[0], items[1:])


def _make_vault_transport(signing_key: Ed25519PrivateKey, *, version: str = "v1") -> httpx.MockTransport:
    """In-memory Vault Transit HTTP transport simulator."""
    store: dict[str, tuple[bytes, bytes]] = {}
    counter = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if request.headers.get("X-Vault-Token") != "root-token":
            return httpx.Response(403, json={"errors": ["permission denied"]})
        if path.startswith("/v1/transit/encrypt/"):
            body = json.loads(request.content)
            pt = base64.b64decode(body["plaintext"])
            ctx = base64.b64decode(body["context"])
            counter["n"] += 1
            ct_token = base64.b64encode(f"simulated-vault-aead-ct-{counter['n']:08d}".encode()).decode("ascii")
            vault_ct = f"vault:{version}:{ct_token}"
            store[vault_ct] = (pt, ctx)
            return httpx.Response(200, json={"data": {"ciphertext": vault_ct}})
        if path.startswith("/v1/transit/decrypt/"):
            body = json.loads(request.content)
            ct = body["ciphertext"]
            ctx = base64.b64decode(body["context"])
            if ct not in store or store[ct][1] != ctx:
                return httpx.Response(400, json={"errors": ["decryption failed"]})
            pt = store[ct][0]
            return httpx.Response(200, json={"data": {"plaintext": base64.b64encode(pt).decode("ascii")}})
        if path.startswith("/v1/transit/sign/"):
            body = json.loads(request.content)
            sig = signing_key.sign(base64.b64decode(body["input"]))
            return httpx.Response(200, json={"data": {"signature": f"vault:v1:{base64.b64encode(sig).decode()}"}})
        if path.startswith("/v1/transit/keys/"):
            pub = signing_key.public_key().public_bytes_raw()
            return httpx.Response(
                200,
                json={"data": {"latest_version": 1, "keys": {"1": {"public_key": base64.b64encode(pub).decode()}}}},
            )
        return httpx.Response(404, json={"errors": ["not found"]})

    return httpx.MockTransport(handler)


class _FakeApiKeysDB:
    """In-memory fake Database for TenantApiKeyStore and WORM audit unit tests."""

    def __init__(self):
        self.is_ready = True
        self.keys: dict[str, dict] = {}
        self.worm_rows: list[dict] = []

    @asynccontextmanager
    async def connection(self):
        db = self

        class _Cursor:
            def __init__(self):
                self._res = []

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def execute(self, sql, params=()):
                s = " ".join(sql.split())
                if s.startswith("SELECT pg_advisory_xact_lock"):
                    self._res = []
                elif "FROM pilot_worm_audit" in s and "ORDER BY sequence DESC" in s:
                    rows = [r for r in db.worm_rows if r["tenant_id"] == params[0]]
                    rows.sort(key=lambda r: r["sequence"], reverse=True)
                    self._res = rows[:1]
                elif s.startswith("INSERT INTO pilot_worm_audit"):
                    db.worm_rows.append(
                        {
                            "tenant_id": params[0],
                            "sequence": params[1],
                            "entry_id": params[2],
                            "prev_hash": params[3],
                            "entry_hash": params[4],
                            "event_type": params[5],
                            "occurred_at": params[6],
                        }
                    )
                    self._res = []
                elif s.startswith("INSERT INTO tenant_api_keys"):
                    row = {
                        "key_id": params[0],
                        "tenant_id": params[1],
                        "actor_id": params[2],
                        "key_hash": params[3],
                        "key_prefix": params[4],
                        "roles": list(params[5]),
                        "issuer_dids": list(params[6]),
                        "label": params[7],
                        "created_at": params[8],
                        "expires_at": params[9],
                        "revoked_at": None,
                        "created_by": params[10],
                        "actor_delegation_verified": True,
                    }
                    db.keys[row["key_id"]] = row
                    self._res = [dict(row)]
                elif "FROM tenant_api_keys WHERE key_hash" in s:
                    match = [dict(r) for r in db.keys.values() if r["key_hash"] == params[0]]
                    self._res = match
                elif "FROM tenant_api_keys WHERE tenant_id = %s AND key_id = %s" in s:
                    row = db.keys.get(params[1])
                    self._res = [dict(row)] if row and row["tenant_id"] == params[0] else []
                elif "FROM tenant_api_keys WHERE tenant_id = %s ORDER BY" in s:
                    rows = [dict(r) for r in db.keys.values() if r["tenant_id"] == params[0]]
                    rows.sort(key=lambda r: (-r["created_at"], r["key_id"]))
                    self._res = rows
                elif s.startswith("UPDATE tenant_api_keys SET revoked_at"):
                    row = db.keys[params[2]]
                    row["revoked_at"] = params[0]
                    self._res = [dict(row)]
                else:  # pragma: no cover
                    raise AssertionError(f"Unexpected SQL: {s}")

            async def fetchone(self):
                return self._res[0] if self._res else None

            async def fetchall(self):
                return list(self._res)

        class _Conn:
            @asynccontextmanager
            async def transaction(self):
                yield self

            def cursor(self, **kwargs):
                return _Cursor()

            async def execute(self, sql, params=()):
                cur = _Cursor()
                await cur.execute(sql, params)
                return cur

        yield _Conn()


# ---------------------------------------------------------------------------
# 1. VaultTransitKeyProvider & load_key_provider_from_env
# ---------------------------------------------------------------------------


def test_vault_transit_provider_roundtrip_and_errors():
    sk = Ed25519PrivateKey.from_private_bytes(bytes([17]) * 32)
    transport = _make_vault_transport(sk)
    provider = VaultTransitKeyProvider(
        base_url="https://vault.example:8200/",
        token="root-token",
        key_name="clearproof-kek",
        namespace="compliance/prod",
        transport=transport,
    )
    assert provider.provider_id == "vault-transit"
    assert provider.active_key_id == "clearproof-kek"

    dek = b"K" * 32
    wrapped = provider.wrap_dek(dek, aad=b"tenant-a/proof")
    assert wrapped.provider_id == "vault-transit"
    assert wrapped.kek_version == "v1"
    assert provider.unwrap_dek(wrapped, aad=b"tenant-a/proof") == dek

    # Wrong AAD fails closed
    with pytest.raises(KeyProviderError, match="HTTP 400"):
        provider.unwrap_dek(wrapped, aad=b"wrong-aad")

    # Sign and public key
    sig = provider.sign_bytes("audit-key", b"checkpoint-payload")
    pub = provider.public_key_bytes("audit-key")
    assert pub == sk.public_key().public_bytes_raw()
    sk.public_key().verify(sig, b"checkpoint-payload")

    # Constructor guards
    with pytest.raises(KeyProviderError, match="https://"):
        VaultTransitKeyProvider(base_url="http://vault.local", token="t", key_name="k")
    local_ok = VaultTransitKeyProvider(
        base_url="http://vault.local", token="root-token", key_name="k", allow_insecure_http=True, transport=transport
    )
    assert local_ok.wrap_dek(dek, aad=b"a").kek_version == "v1"
    with pytest.raises(KeyProviderError, match="token"):
        VaultTransitKeyProvider(base_url="https://vault.example", token="", key_name="k")
    with pytest.raises(KeyProviderError, match="timeout"):
        VaultTransitKeyProvider(base_url="https://vault.example", token="t", key_name="k", timeout_seconds=0)

    # DEK / unwrap / sign / pubkey validation branches
    with pytest.raises(KeyProviderError, match="32 bytes"):
        provider.wrap_dek(b"short", aad=b"a")
    with pytest.raises(KeyProviderError, match="different KeyProvider"):
        provider.unwrap_dek(
            WrappedDek(
                provider_id="other",
                kek_version="v1",
                nonce_b64="dmF1bHQtdHJhbnNpdC12MQ==",
                ciphertext_b64=wrapped.ciphertext_b64,
            ),
            aad=b"a",
        )
    with pytest.raises(KeyProviderError, match="Malformed"):
        provider.unwrap_dek(
            WrappedDek(
                provider_id="vault-transit",
                kek_version="v1",
                nonce_b64="dmF1bHQtdHJhbnNpdC12MQ==",
                ciphertext_b64="!!!not-base64-at-all!!!1234567890",
            ),
            aad=b"a",
        )
    with pytest.raises(KeyProviderError, match="signing key"):
        provider.sign_bytes("../bad", b"x")
    with pytest.raises(KeyProviderError, match="public key"):
        provider.public_key_bytes("../bad")


def test_vault_transit_malformed_responses():
    def _prov(fn):
        return VaultTransitKeyProvider(
            base_url="https://vault.example",
            token="t",
            key_name="k",
            transport=httpx.MockTransport(fn),
        )

    # Network error
    def _boom(req):
        raise httpx.ConnectError("down")

    with pytest.raises(KeyProviderError, match="request failed"):
        _prov(_boom).wrap_dek(b"a" * 32, aad=b"x")

    # Non-JSON response
    with pytest.raises(KeyProviderError, match="invalid JSON"):
        _prov(lambda r: httpx.Response(200, content=b"not-json")).wrap_dek(b"a" * 32, aad=b"x")

    # Missing data dict
    with pytest.raises(KeyProviderError, match="missing data"):
        _prov(lambda r: httpx.Response(200, json={"data": "nope"})).wrap_dek(b"a" * 32, aad=b"x")

    # Missing ciphertext
    with pytest.raises(KeyProviderError, match="valid ciphertext"):
        _prov(lambda r: httpx.Response(200, json={"data": {"ciphertext": "bad"}})).wrap_dek(b"a" * 32, aad=b"x")

    wrapped = WrappedDek(
        provider_id="vault-transit",
        kek_version="v1",
        nonce_b64="dmF1bHQtdHJhbnNpdC12MQ==",
        ciphertext_b64=base64.b64encode(b"vault:v1:c2ltdWxhdGVkLXZhdWx0LWN0LTAwMDAwMDAx").decode(),
    )
    with pytest.raises(KeyProviderError, match="missing plaintext"):
        _prov(lambda r: httpx.Response(200, json={"data": {}})).unwrap_dek(wrapped, aad=b"x")
    with pytest.raises(KeyProviderError, match="malformed plaintext"):
        _prov(lambda r: httpx.Response(200, json={"data": {"plaintext": "!!!"}})).unwrap_dek(wrapped, aad=b"x")
    with pytest.raises(KeyProviderError, match="invalid length"):
        _prov(
            lambda r: httpx.Response(200, json={"data": {"plaintext": base64.b64encode(b"short").decode()}})
        ).unwrap_dek(wrapped, aad=b"x")
    with pytest.raises(KeyProviderError, match="valid signature"):
        _prov(lambda r: httpx.Response(200, json={"data": {"signature": "bad"}})).sign_bytes("k", b"x")
    with pytest.raises(KeyProviderError, match="missing public_key"):
        _prov(lambda r: httpx.Response(200, json={"data": {"latest_version": 1, "keys": {}}})).public_key_bytes("k")
    with pytest.raises(KeyProviderError, match="invalid base64"):
        _prov(
            lambda r: httpx.Response(200, json={"data": {"latest_version": 1, "keys": {"1": {"public_key": "!!!"}}}})
        ).public_key_bytes("k")
    with pytest.raises(KeyProviderError, match="32 bytes"):
        _prov(
            lambda r: httpx.Response(
                200,
                json={
                    "data": {"latest_version": 1, "keys": {"1": {"public_key": base64.b64encode(b"short").decode()}}}
                },
            )
        ).public_key_bytes("k")


def test_load_key_provider_from_env():
    kr = _keyring(("v1", b"a" * 32))
    assert load_key_provider_from_env(kr, {}) is None
    local = load_key_provider_from_env(kr, {"CLEARPROOF_KMS_PROVIDER": "local"})
    assert isinstance(local, LocalKeyringProvider)
    vault = load_key_provider_from_env(
        kr,
        {
            "CLEARPROOF_KMS_PROVIDER": "vault-transit",
            "CLEARPROOF_VAULT_ADDR": "https://vault.example",
            "CLEARPROOF_VAULT_TOKEN": "tok",
            "CLEARPROOF_VAULT_TRANSIT_KEY": "cp-kek",
        },
    )
    assert isinstance(vault, VaultTransitKeyProvider)
    with pytest.raises(KeyProviderError, match="Unsupported"):
        load_key_provider_from_env(kr, {"CLEARPROOF_KMS_PROVIDER": "bogus"})


# ---------------------------------------------------------------------------
# 2. RecordCipher KMS integration + backward compat + rewrap
# ---------------------------------------------------------------------------


def test_record_cipher_kms_envelope_and_rewrap():
    kr_v1 = _keyring(("v1", b"1" * 32))
    kr_v2 = _keyring(("v2", b"2" * 32), ("v1", b"1" * 32))

    # Reject non-KeyProvider
    with pytest.raises(TypeError):
        RecordCipher(kr_v1, key_provider="not-a-provider")  # type: ignore[arg-type]

    # Legacy keyring record sealed without KMS
    legacy_cipher = RecordCipher(kr_v1)
    legacy_row = {**legacy_cipher.seal("t1", "proof", "rec-1", 1, {"status": "ok"}), "revision": 1}

    # Upgrade to KMS-backed RecordCipher: opens legacy row AND seals new rows with CPK1
    kms_v1 = RecordCipher(kr_v1, key_provider=LocalKeyringProvider(kr_v1))
    assert kms_v1.open("t1", "proof", "rec-1", legacy_row) == {"status": "ok"}

    kms_row = {**kms_v1.seal("t1", "proof", "rec-2", 1, {"status": "kms"}), "revision": 1}
    assert kms_row["ciphertext"].startswith(b"CPK1")
    assert len(kms_row["key_id"]) == 64
    assert kms_v1.open("t1", "proof", "rec-2", kms_row) == {"status": "kms"}

    # Rewrap upgrades legacy row to CPK1 and rotates v1 -> v2 KEK
    kms_v2 = RecordCipher(kr_v2, key_provider=LocalKeyringProvider(kr_v2))
    rewrapped_legacy = {**kms_v2.rewrap("t1", "proof", "rec-1", legacy_row), "revision": 1}
    assert rewrapped_legacy["ciphertext"].startswith(b"CPK1")
    assert kms_v2.open("t1", "proof", "rec-1", rewrapped_legacy) == {"status": "ok"}

    rewrapped_v2 = {**kms_v2.rewrap("t1", "proof", "rec-2", kms_row), "revision": 1}
    assert rewrapped_v2["key_id"] != kms_row["key_id"]
    assert kms_v2.open("t1", "proof", "rec-2", rewrapped_v2) == {"status": "kms"}

    # Failure branches on CPK1
    with pytest.raises(RecordIntegrityError):
        legacy_cipher.open("t1", "proof", "rec-2", kms_row)
    with pytest.raises(RecordIntegrityError):
        kms_v1.open("t1", "proof", "rec-2", {**kms_row, "ciphertext": b"CPK1"})
    with pytest.raises(RecordIntegrityError):
        kms_v1.open("t1", "proof", "rec-2", {**kms_row, "ciphertext": b"CPK1\x00\x00" + b"x" * 20})
    with pytest.raises(RecordIntegrityError):
        kms_v1.open("t1", "proof", "rec-2", {**kms_row, "key_id": "0" * 64})
    with pytest.raises(RecordIntegrityError):
        kms_v1.open("t1", "proof", "rec-2", {**kms_row, "content_tag": "f" * 64})

    # Tampered content_tag check when AES-GCM tag matches (direct craft)
    class _BrokenWrapProvider(LocalKeyringProvider):
        def wrap_dek(self, plaintext_dek: bytes, *, aad: bytes) -> WrappedDek:
            raise KeyProviderError("kms unavailable")

    broken_cipher = RecordCipher(kr_v1, key_provider=_BrokenWrapProvider(kr_v1))
    with pytest.raises(RecordIntegrityError, match="wrapping failed"):
        broken_cipher.seal("t1", "proof", "rec-3", 1, {"a": 1})

    # Craft a CPK1 ciphertext with matching AES-GCM AAD but mismatched content_tag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    dek = b"D" * 32
    prov = LocalKeyringProvider(kr_v1)
    wrapped = prov.wrap_dek(dek, aad=RecordCipher._kms_wrap_aad("t1", "proof", "rec-4", 1))
    kid = RecordCipher.kms_key_id(wrapped.provider_id, wrapped.kek_version)
    bad_tag = "a" * 64
    nonce = b"N" * 12
    aad = RecordCipher._aad("t1", "proof", "rec-4", 1, kid, bad_tag)
    raw_ct = AESGCM(RecordCipher._derive_from_raw(dek, "t1", "encryption")).encrypt(nonce, b'{"x":1}', aad)
    wb = json.dumps(wrapped.model_dump(mode="json"), separators=(",", ":"), sort_keys=True).encode()
    crafted = {
        "revision": 1,
        "key_id": kid,
        "content_tag": bad_tag,
        "nonce": nonce,
        "ciphertext": b"CPK1" + len(wb).to_bytes(2, "big") + wb + raw_ct,
    }
    with pytest.raises(RecordIntegrityError):
        kms_v1.open("t1", "proof", "rec-4", crafted)


# ---------------------------------------------------------------------------
# 3. Multi-key JWT rotation & Durable Multi-Tenant API Keys
# ---------------------------------------------------------------------------


def test_multi_key_jwt_rotation():
    k1 = ec.generate_private_key(ec.SECP256R1())
    k2 = ec.generate_private_key(ec.SECP256R1())
    p1 = (
        k1.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    p2 = (
        k2.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )

    cfg = AuthConfig.from_env({"AUTH_MODE": "jwt", "JWT_PUBLIC_KEYS": json.dumps({"kid-1": p1, "kid-2": p2})})
    now = int(time.time())
    t1 = jwt.encode(
        {"sub": "u1", "iss": cfg.jwt_issuer, "aud": cfg.jwt_audience, "iat": now, "exp": now + 60},
        k1,
        algorithm="ES256",
        headers={"kid": "kid-1"},
    )
    t2 = jwt.encode(
        {"sub": "u2", "iss": cfg.jwt_issuer, "aud": cfg.jwt_audience, "iat": now, "exp": now + 60},
        k2,
        algorithm="ES256",
        headers={"kid": "kid-2"},
    )
    assert auth_mod.verify_jwt_token(t1, config=cfg)["sub"] == "u1"
    assert auth_mod.verify_jwt_token(t2, config=cfg)["sub"] == "u2"

    # Unknown kid rejected when no single fallback key
    t_unknown = jwt.encode(
        {"sub": "u3", "iss": cfg.jwt_issuer, "aud": cfg.jwt_audience, "iat": now, "exp": now + 60},
        k1,
        algorithm="ES256",
        headers={"kid": "kid-999"},
    )
    with pytest.raises(HTTPException) as exc:
        auth_mod.verify_jwt_token(t_unknown, config=cfg)
    assert exc.value.status_code == 401

    # Unknown kid falls back to single jwt_public_key when both are configured
    cfg_fallback = AuthConfig.from_env(
        {"AUTH_MODE": "jwt", "JWT_PUBLIC_KEY": p1, "JWT_PUBLIC_KEYS": json.dumps({"kid-2": p2})}
    )
    assert auth_mod.verify_jwt_token(t_unknown, config=cfg_fallback)["sub"] == "u3"

    # Malformed token header
    with pytest.raises(HTTPException) as exc2:
        auth_mod.verify_jwt_token("not-a-jwt", config=cfg)
    assert exc2.value.status_code == 401

    # Invalid JWT_PUBLIC_KEYS env parsing
    with pytest.raises(ValueError):
        AuthConfig.from_env({"JWT_PUBLIC_KEYS": "[]"})
    with pytest.raises(ValueError):
        AuthConfig.from_env({"JWT_PUBLIC_KEYS": json.dumps({"": p1})})


@pytest.mark.asyncio
async def test_tenant_admin_cannot_delegate_scope_it_does_not_hold():
    """tenant:admin manages keys but is not a superuser: it cannot mint or rotate into a wider scope."""
    db = _FakeApiKeysDB()
    store = TenantApiKeyStore(db)
    narrow_admin = Principal(
        tenant_id="vasp-a",
        actor_id="admin-n",
        roles=("tenant:admin", "usage:read"),
        delegable_actors=("esc-1", "esc-2", "esc-3", "dec-bot"),
    )
    for request in (
        CreateApiKeyRequest(actor_id="esc-1", roles=("evidence:decrypt",)),
        CreateApiKeyRequest(actor_id="esc-2", roles=("proof:consume", "usage:read")),
        CreateApiKeyRequest(actor_id="esc-3", roles=("credential:issue",), issuer_dids=("did:web:issuer.example",)),
    ):
        with pytest.raises(ApiKeyScopeError):
            await store.create(narrow_admin, request, now=1000)

    # A broader admin creates a decrypt key; the narrow admin may not rotate it into its own hands.
    wide_admin = Principal(
        tenant_id="vasp-a",
        actor_id="admin-w",
        roles=("tenant:admin", "evidence:decrypt"),
        delegable_actors=("dec-bot",),
    )
    wide_key = await store.create(
        wide_admin, CreateApiKeyRequest(actor_id="dec-bot", roles=("evidence:decrypt",)), now=1000
    )
    with pytest.raises(ApiKeyScopeError):
        await store.rotate(narrow_admin, wide_key["key_id"], now=1100)
    # Even an admin holding matching roles cannot mint or rotate a key for an undelegated actor (W1-#1).
    other_wide_admin = Principal(
        tenant_id="vasp-a",
        actor_id="admin-other",
        roles=("tenant:admin", "evidence:decrypt"),
    )
    with pytest.raises(ApiKeyScopeError):
        await store.create(
            other_wide_admin, CreateApiKeyRequest(actor_id="dec-bot", roles=("evidence:decrypt",)), now=1100
        )
    with pytest.raises(ApiKeyScopeError):
        await store.rotate(other_wide_admin, wide_key["key_id"], now=1100)
    # Delegated API key preserves created_by -> delegated_by and cannot re-delegate other actors.
    delegated_principal = await store.authenticate(wide_key["api_key"], now=1200)
    assert delegated_principal is not None and delegated_principal.delegated_by == "admin-w"
    delegated_admin = Principal(
        tenant_id="vasp-a",
        actor_id="delegated-admin",
        roles=("tenant:admin", "usage:read"),
        delegable_actors=("sub-bot",),
        delegated_by="admin-w",
    )
    with pytest.raises(ApiKeyScopeError):
        await store.create(delegated_admin, CreateApiKeyRequest(actor_id="sub-bot", roles=("usage:read",)), now=1200)
    # Delegated admin creating a same-actor key preserves original delegator attribution (W1-#1).
    same_actor_delegated = await store.create(
        delegated_admin, CreateApiKeyRequest(actor_id="delegated-admin", roles=("usage:read",)), now=1200
    )
    assert same_actor_delegated["created_by"] == "admin-w"
    reauth = await store.authenticate(same_actor_delegated["api_key"], now=1201)
    assert reauth is not None and reauth.delegated_by == "admin-w"
    # Pre-fix cross-actor keys (actor_delegation_verified=False) fail closed until rotated by an authorized admin.
    db.keys[wide_key["key_id"]]["actor_delegation_verified"] = False
    assert await store.authenticate(wide_key["api_key"], now=1201) is None
    reapproved = await store.rotate(wide_admin, wide_key["key_id"], now=1202)
    assert await store.authenticate(reapproved["api_key"], now=1203) is not None
    # Self-key creation always works without delegable_actors and sets delegated_by=None.
    self_key = await store.create(
        other_wide_admin, CreateApiKeyRequest(actor_id="admin-other", roles=("evidence:decrypt",)), now=1200
    )
    self_auth = await store.authenticate(self_key["api_key"], now=1201)
    assert self_auth is not None and self_auth.delegated_by is None
    # Unverified legacy same-actor key (actor_delegation_verified=False) also fails closed until rotated.
    db.keys[self_key["key_id"]]["actor_delegation_verified"] = False
    assert await store.authenticate(self_key["api_key"], now=1201) is None


@pytest.mark.asyncio
async def test_tenant_api_key_store_and_auth_middleware():
    db = _FakeApiKeysDB()
    cipher = RecordCipher(_keyring(("v1", b"z" * 32)))
    store = TenantApiKeyStore(db)
    admin = Principal(
        tenant_id="vasp-a",
        actor_id="admin-1",
        roles=("tenant:admin", "evidence:decrypt", "proof:inspect", "usage:read"),
        issuer_dids=("did:web:issuer.example",),
        delegable_actors=("svc-bot", "a", "b", "c", "mw-bot", "bot-1", "bot-2", "esc-bot", "dec-bot"),
    )

    created = await store.create(
        admin,
        CreateApiKeyRequest(
            actor_id="svc-bot",
            roles=("proof:inspect", "usage:read"),
            issuer_dids=("did:web:issuer.example",),
            label="prod-bot",
            expires_at=2000,
        ),
        now=1000,
        cipher=cipher,
    )
    raw_secret = created["api_key"]
    assert raw_secret.startswith("cp_live_")
    assert len(hash_api_key(raw_secret)) == 64
    assert len(db.worm_rows) == 1 and db.worm_rows[0]["event_type"] == "api_key_created"

    # Authenticate active key, reject expired / missing / invalid input
    p = await store.authenticate(raw_secret, now=1500)
    assert p is not None and p.tenant_id == "vasp-a" and p.actor_id == "svc-bot"
    assert await store.authenticate(raw_secret, now=2000) is None
    assert await store.authenticate("cp_live_wrong", now=1500) is None
    assert await store.authenticate("", now=1500) is None

    # List keys (no secret or hash exposed)
    listed = await store.list_keys(admin)
    assert len(listed) == 1
    assert "api_key" not in listed[0] and "key_hash" not in listed[0]

    # Validation errors on create/revoke/rotate
    with pytest.raises(ValueError):
        await store.create(admin, CreateApiKeyRequest(actor_id="a", roles=("usage:read",)), now=-1)
    with pytest.raises(ValueError):
        await store.create(admin, CreateApiKeyRequest(actor_id="a", roles=("usage:read",), expires_at=1000), now=1000)
    with pytest.raises(ValueError):
        await store.revoke(admin, created["key_id"], now=-1)
    with pytest.raises(ApiKeyNotFound):
        await store.revoke(admin, "missing-key", now=1200)
    with pytest.raises(ValueError):
        await store.rotate(admin, created["key_id"], now=-1)
    with pytest.raises(ValueError):
        await store.rotate(admin, created["key_id"], now=1200, expires_at=1200)
    with pytest.raises(ApiKeyNotFound):
        await store.rotate(admin, "missing-key", now=1200)

    # Rotate key atomically: old stops working, new works
    rotated = await store.rotate(admin, created["key_id"], now=1600, expires_at=3000, cipher=cipher)
    assert await store.authenticate(raw_secret, now=1650) is None
    p2 = await store.authenticate(rotated["api_key"], now=1650)
    assert p2 is not None and p2.actor_id == "svc-bot"
    assert db.worm_rows[-1]["event_type"] == "api_key_rotated"

    # Cannot rotate an already-revoked key
    with pytest.raises(ApiKeyConflict):
        await store.rotate(admin, created["key_id"], now=1700)

    # Revoke (and idempotent re-revoke)
    rev1 = await store.revoke(admin, rotated["key_id"], now=1700, cipher=cipher)
    assert rev1["revoked_at"] == 1700
    assert await store.authenticate(rotated["api_key"], now=1701) is None
    rev2 = await store.revoke(admin, rotated["key_id"], now=1800, cipher=cipher)
    assert rev2["revoked_at"] == 1700

    # Without cipher (no extra WORM write)
    no_worm = await store.create(admin, CreateApiKeyRequest(actor_id="b", roles=("usage:read",)), now=1900)
    await store.rotate(admin, no_worm["key_id"], now=1910)
    await store.revoke(admin, no_worm["key_id"], now=1920)
    # Also test revoke without cipher on an active key
    no_worm2 = await store.create(admin, CreateApiKeyRequest(actor_id="c", roles=("usage:read",)), now=1930)
    await store.revoke(admin, no_worm2["key_id"], now=1940)

    # End-to-end middleware resolution (DB-backed tenant-api-key + static fallback + 401 when no static key)
    fresh = await store.create(
        admin,
        CreateApiKeyRequest(actor_id="mw-bot", roles=("usage:read", "tenant:admin")),
        now=int(time.time()) - 10,
    )
    app = FastAPI()
    app.state.db = db
    app.state.auth_config = AuthConfig(auth_mode="api-key", api_key="")

    @app.get("/whoami")
    async def whoami(principal: Principal = TenantPrincipalDependency if False else None):  # pragma: no cover
        return principal

    from fastapi import Depends

    app2 = FastAPI()
    app2.state.db = db
    app2.state.auth_config = AuthConfig(auth_mode="api-key", api_key="")

    @app2.get("/whoami")
    async def whoami2(principal: Principal = Depends(TenantPrincipalDependency)):
        return {"tenant_id": principal.tenant_id, "actor_id": principal.actor_id, "roles": list(principal.roles)}

    client = TestClient(app2)
    r_ok = client.get("/whoami", headers={"X-API-Key": fresh["api_key"]})
    assert r_ok.status_code == 200 and r_ok.json()["tenant_id"] == "vasp-a"
    r_bad = client.get("/whoami", headers={"X-API-Key": "wrong-key"})
    assert r_bad.status_code == 401

    # Fallback to static key when DB doesn't match and static key is configured
    app2.state.auth_config = AuthConfig(
        auth_mode="api-key",
        api_key="static-fallback-key",
        api_key_tenant_id="static-tenant",
        api_key_actor_id="static-actor",
        api_key_roles=("usage:read",),
    )
    r_static = client.get("/whoami", headers={"X-API-Key": "static-fallback-key"})
    assert r_static.status_code == 200 and r_static.json()["tenant_id"] == "static-tenant"


def test_admin_api_keys_routes():
    db = _FakeApiKeysDB()
    cipher = RecordCipher(_keyring(("v1", b"q" * 32)))
    admin = Principal(
        tenant_id="vasp-a",
        actor_id="admin-1",
        roles=("tenant:admin", "evidence:decrypt", "proof:inspect", "usage:read"),
        issuer_dids=("did:web:issuer.example",),
        delegable_actors=("svc-bot", "a", "b", "c", "mw-bot", "bot-1", "bot-2", "esc-bot", "dec-bot"),
    )

    app = FastAPI()
    app.state.db = db
    app.state.record_cipher = cipher
    app.dependency_overrides[TenantPrincipalDependency] = lambda: admin
    app.dependency_overrides[admin_keys_route.pilot_admin_keys_limiter] = lambda: None
    app.include_router(admin_keys_route.router)

    client = TestClient(app)
    with patch.object(admin_keys_route, "api_key_time", return_value=5000):
        # Create
        r = client.post(
            "/pilot/admin/api-keys",
            json={"actor_id": "bot-1", "roles": ["usage:read"], "label": "ci"},
        )
        assert r.status_code == 201
        key_id = r.json()["key_id"]

        # List
        r_list = client.get("/pilot/admin/api-keys")
        assert r_list.status_code == 200 and len(r_list.json()["keys"]) == 1

        # Rotate (empty body + explicit expires_at body)
        r_rot = client.post(f"/pilot/admin/api-keys/{key_id}/rotate", content=b"")
        assert r_rot.status_code == 201
        new_id = r_rot.json()["key_id"]
        r_rot2 = client.post(f"/pilot/admin/api-keys/{new_id}/rotate", json={"expires_at": 9000})
        assert r_rot2.status_code == 201
        newest_id = r_rot2.json()["key_id"]

        # Rotate already-revoked -> 409; missing -> 404
        assert client.post(f"/pilot/admin/api-keys/{key_id}/rotate", content=b"{}").status_code == 409
        assert client.post("/pilot/admin/api-keys/missing/rotate", content=b"{}").status_code == 404

        # Scope escalation via create or rotate translates ApiKeyScopeError -> HTTP 403
        r_scope = client.post(
            "/pilot/admin/api-keys",
            json={"actor_id": "esc-bot", "roles": ["proof:consume"]},
        )
        assert r_scope.status_code == 403
        r_dec = client.post(
            "/pilot/admin/api-keys",
            json={"actor_id": "dec-bot", "roles": ["evidence:decrypt"]},
        )
        assert r_dec.status_code == 201
        dec_key_id = r_dec.json()["key_id"]
        narrow_admin = Principal(tenant_id="vasp-a", actor_id="admin-narrow", roles=("tenant:admin", "usage:read"))
        app.dependency_overrides[TenantPrincipalDependency] = lambda: narrow_admin
        assert client.post(f"/pilot/admin/api-keys/{dec_key_id}/rotate", content=b"{}").status_code == 403
        app.dependency_overrides[TenantPrincipalDependency] = lambda: admin

        # Revoke + missing 404
        assert client.post(f"/pilot/admin/api-keys/{newest_id}/revoke").status_code == 200
        assert client.post("/pilot/admin/api-keys/missing/revoke").status_code == 404

        # Query param rejections & invalid JSON / invalid expires_at
        assert client.post("/pilot/admin/api-keys?x=1", json={}).status_code == 422
        assert client.post("/pilot/admin/api-keys", content=b"{bad").status_code == 422
        assert (
            client.post(
                "/pilot/admin/api-keys",
                json={"actor_id": "bot-2", "roles": ["usage:read"], "expires_at": 4000},
            ).status_code
            == 422
        )
        assert client.get("/pilot/admin/api-keys?x=1").status_code == 422
        assert client.post(f"/pilot/admin/api-keys/{newest_id}/revoke?x=1").status_code == 422
        assert client.post(f"/pilot/admin/api-keys/{newest_id}/rotate?x=1").status_code == 422
        assert client.post(f"/pilot/admin/api-keys/{newest_id}/rotate", content=b"{bad").status_code == 422

    # Unconfigured DB / cipher -> 503
    app.state.record_cipher = None
    with patch.object(admin_keys_route, "require_record_cipher", side_effect=RuntimeError("no key")):
        assert client.get("/pilot/admin/api-keys").status_code == 503
    app.state.db = None
    assert client.get("/pilot/admin/api-keys").status_code == 503
    # Default clock helper covered
    assert admin_keys_route.api_key_time() > 0


# ---------------------------------------------------------------------------
# 4. Generic Custody Webhook Route
# ---------------------------------------------------------------------------


def test_custody_webhook_route_hmac_ed25519_and_errors():
    secret = b"S" * 32
    scope = TransferScope(
        tenant_id="vasp-a",
        transfer_id="tx-1",
        chain_id="11155111",
        registry_address="0x" + "1" * 40,
    )
    binding = CustodyWebhookBinding(
        provider="bitgo",
        scope=scope,
        source_id="bitgo-src",
        provider_transfer_id="bg-99",
        asset_id="eip155:11155111/erc20:" + "2" * 40,
    )
    runtime = custody_route.CustodyIntegrationRuntime(
        integration_id="bitgo-main",
        verifier=CustodyWebhookVerifier(scheme="hmac-sha256", key_bytes=secret),
        binding=binding,
    )
    principal = Principal(tenant_id="vasp-a", actor_id="relay-1", roles=("events:ingest", "evidence:decrypt"))
    fake_events = SimpleNamespace(_ingest_with_evidence=AsyncMock(return_value={"event_id": "e1", "duplicate": False}))

    app = FastAPI()
    app.state.custody_integrations = {("vasp-a", "bitgo-main"): runtime}
    app.dependency_overrides[TenantPrincipalDependency] = lambda: principal
    app.dependency_overrides[custody_route.pilot_custody_limiter] = lambda: None
    app.include_router(custody_route.router)

    payload = json.dumps(
        {
            "schema_version": "clearproof-custody-webhook-v1",
            "provider": "bitgo",
            "event_id": "evt-1",
            "provider_transfer_id": "bg-99",
            "asset_id": binding.asset_id,
            "sequence": 1,
            "status": "CONFIRMED",
            "occurred_at": 1000,
        }
    ).encode()
    sig = hmac.new(secret, b"clearproof/custody-webhook/v1\x001000\x00" + payload, hashlib.sha256).hexdigest()

    client = TestClient(app)
    with (
        patch.object(custody_route, "custody_time", return_value=1010),
        patch.object(custody_route, "event_service", return_value=fake_events),
    ):
        r = client.post(
            "/pilot/custody/bitgo-main",
            content=payload,
            headers={"X-Clearproof-Signature": sig, "X-Clearproof-Timestamp": "1000"},
        )
        assert r.status_code == 200
        assert r.json()["provider"] == "bitgo" and r.json()["event_id"] == "e1"
        assert fake_events._ingest_with_evidence.await_args.kwargs["method"] == "custody"
        assert len(fake_events._ingest_with_evidence.await_args.kwargs["evidence"]) == 1

        # Error mappings
        assert client.post("/pilot/custody/bitgo-main?q=1", content=payload).status_code == 422
        assert client.post("/pilot/custody/unknown", content=payload).status_code == 404
        assert client.post("/pilot/custody/bitgo-main", content=payload).status_code == 401
        assert (
            client.post(
                "/pilot/custody/bitgo-main",
                content=payload,
                headers={"X-Clearproof-Signature": sig, "X-Clearproof-Timestamp": "not-int"},
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/pilot/custody/bitgo-main",
                content=payload,
                headers={"X-Clearproof-Signature": "00" * 32, "X-Clearproof-Timestamp": "1000"},
            ).status_code
            == 422
        )

        fake_events._ingest_with_evidence = AsyncMock(side_effect=EventAuthorityError("denied"))
        assert (
            client.post(
                "/pilot/custody/bitgo-main",
                content=payload,
                headers={"X-Clearproof-Signature": sig, "X-Clearproof-Timestamp": "1000"},
            ).status_code
            == 403
        )
        fake_events._ingest_with_evidence = AsyncMock(side_effect=RecordConflict("dup"))
        assert (
            client.post(
                "/pilot/custody/bitgo-main",
                content=payload,
                headers={"X-Clearproof-Signature": sig, "X-Clearproof-Timestamp": "1000"},
            ).status_code
            == 409
        )
        fake_events._ingest_with_evidence = AsyncMock(side_effect=ValueError("cap"))
        assert (
            client.post(
                "/pilot/custody/bitgo-main",
                content=payload,
                headers={"X-Clearproof-Signature": sig, "X-Clearproof-Timestamp": "1000"},
            ).status_code
            == 422
        )

    app.state.custody_integrations = None
    assert client.post("/pilot/custody/bitgo-main", content=payload).status_code == 503
    assert custody_route.custody_time() > 0


# ---------------------------------------------------------------------------
# 5. Declarative Runtime Bootstrap & FastAPI Lifespan Wiring
# ---------------------------------------------------------------------------


def _bilateral_factory_ok(db, cipher):
    sk = Ed25519PrivateKey.from_private_bytes(bytes([4]) * 32)
    pub = sk.public_key().public_bytes_raw().hex()
    peer = BilateralPeerAuthority(
        peer_did="did:web:peer.example",
        endpoint="https://peer.example/pilot/bilateral/receive",
        public_key=pub,
        not_before=1,
        not_after=9999999999,
    )
    sender = BilateralSenderConfig(
        sender_did="did:web:sender.example",
        signing_key=sk,
        peer_trust=BilateralPeerTrustStore([peer]),
        source_id="bilat-f",
        scope=TransferScope(
            tenant_id="tenant-f", transfer_id="tx-f", chain_id="11155111", registry_address="0x" + "1" * 40
        ),
    )
    # Build real BilateralReceiverConfig instance with durable replay_store (type check is exact)
    from src.storage.bilateral_replay import BilateralReplayStore

    real_recv = object.__new__(BilateralReceiverConfig)
    object.__setattr__(real_recv, "replay_store", BilateralReplayStore(db))
    object.__setattr__(real_recv, "seen_request_ids", None)
    return {"tenant-f": sender}, {"did:web:recv.example": real_recv}


def _bilateral_factory_no_durable_replay(db, cipher):
    real_recv = object.__new__(BilateralReceiverConfig)
    object.__setattr__(real_recv, "replay_store", None)
    object.__setattr__(real_recv, "seen_request_ids", set())
    return {}, {"did:web:recv.example": real_recv}


async def _bilateral_factory_async(db, cipher):
    return _bilateral_factory_ok(db, cipher)


def _bilateral_factory_bad_tuple(db, cipher):
    return ("only-one",)


def _bilateral_factory_bad_dicts(db, cipher):
    return [], {}


def _bilateral_factory_bad_sender(db, cipher):
    return {"tenant-f": "not-a-sender"}, {}


def _bilateral_factory_bad_recv(db, cipher):
    return {}, {"did:web:recv.example": "not-a-recv"}


@pytest.mark.asyncio
async def test_declarative_bootstrap_loaders(tmp_path: Path):
    # Empty env returns empty dicts
    assert load_audit_checkpoint_signers({}) == {}
    assert load_custody_integrations({}) == {}
    assert load_declarative_bilateral_senders({}) == {}
    assert await load_bilateral_endpoints(None, None, {}) == ({}, {})
    assert load_declarative_runtimes({}) == {}

    # Audit signers
    seed_hex = (bytes([7]) * 32).hex()
    signers = load_audit_checkpoint_signers(
        {"PILOT_AUDIT_SIGNERS": json.dumps({"signers": [{"tenant_id": "t1", "ed25519_private_key_hex": seed_hex}]})}
    )
    assert "t1" in signers
    with pytest.raises(ValueError, match="Duplicate"):
        load_audit_checkpoint_signers(
            {
                "PILOT_AUDIT_SIGNERS": json.dumps(
                    {
                        "signers": [
                            {"tenant_id": "t1", "ed25519_private_key_hex": seed_hex},
                            {"tenant_id": "t1", "ed25519_private_key_hex": seed_hex},
                        ]
                    }
                )
            }
        )

    # Custody integrations
    custody_entry = {
        "integration_id": "bitgo-1",
        "scheme": "hmac-sha256",
        "key_hex": ("ab" * 32),
        "binding": {
            "provider": "bitgo",
            "scope": {
                "tenant_id": "t1",
                "transfer_id": "tx-1",
                "chain_id": "11155111",
                "registry_address": "0x" + "1" * 40,
            },
            "source_id": "bitgo-src",
            "provider_transfer_id": "bg-1",
            "asset_id": "eip155:11155111/erc20:" + "2" * 40,
        },
    }
    loaded_c = load_custody_integrations({"PILOT_CUSTODY_INTEGRATIONS": json.dumps({"integrations": [custody_entry]})})
    assert ("t1", "bitgo-1") in loaded_c
    with pytest.raises(ValueError, match="Duplicate"):
        load_custody_integrations(
            {"PILOT_CUSTODY_INTEGRATIONS": json.dumps({"integrations": [custody_entry, custody_entry]})}
        )

    # Bilateral senders + factory
    sk = Ed25519PrivateKey.from_private_bytes(bytes([9]) * 32)
    pub = sk.public_key().public_bytes_raw().hex()
    sender_spec = {
        "tenant_id": "t1",
        "sender_did": "did:web:a.example",
        "signing_key_hex": (bytes([9]) * 32).hex(),
        "source_id": "bilat-a",
        "scope": {
            "tenant_id": "t1",
            "transfer_id": "tx-1",
            "chain_id": "11155111",
            "registry_address": "0x" + "1" * 40,
        },
        "peers": [
            {
                "peer_did": "did:web:b.example",
                "endpoint": "https://b.example/pilot/bilateral/receive",
                "public_key": pub,
                "not_before": 1,
                "not_after": 9999999999,
            }
        ],
    }
    senders = load_declarative_bilateral_senders({"PILOT_BILATERAL_SENDERS": json.dumps({"senders": [sender_spec]})})
    assert "t1" in senders
    with pytest.raises(ValueError, match="Duplicate or mismatched"):
        load_declarative_bilateral_senders(
            {"PILOT_BILATERAL_SENDERS": json.dumps({"senders": [sender_spec, sender_spec]})}
        )

    # Bilateral factory sync & async + errors
    s1, r1 = await load_bilateral_endpoints(
        object(),
        None,
        {
            "PILOT_BILATERAL_SENDERS": json.dumps({"senders": [sender_spec]}),
            "PILOT_BILATERAL_FACTORY": f"{__name__}:_bilateral_factory_ok",
        },
    )
    assert set(s1) == {"t1", "tenant-f"} and "did:web:recv.example" in r1
    s2, _ = await load_bilateral_endpoints(
        object(), None, {"PILOT_BILATERAL_FACTORY": f"{__name__}:_bilateral_factory_async"}
    )
    assert "tenant-f" in s2
    with pytest.raises(RuntimeError, match="Invalid operator bilateral"):
        await load_bilateral_endpoints(None, None, {"PILOT_BILATERAL_FACTORY": f"{__name__}:_bilateral_factory_ok"})
    for bad_fn in (
        "_bilateral_factory_bad_tuple",
        "_bilateral_factory_bad_dicts",
        "_bilateral_factory_bad_sender",
        "_bilateral_factory_bad_recv",
        "_bilateral_factory_no_durable_replay",
    ):
        with pytest.raises(RuntimeError, match="could not be loaded"):
            await load_bilateral_endpoints(object(), None, {"PILOT_BILATERAL_FACTORY": f"{__name__}:{bad_fn}"})

    # Declarative runtimes (verifier-only + prover + sanctions + decision signer + errors)
    sanctions_path = tmp_path / "sanctions.json"
    from src.registry.pilot_sanctions import PilotSanctionsTree

    tree = PilotSanctionsTree(["0x" + "1" * 40])
    sanctions_path.write_text(json.dumps(tree.artifact()), encoding="utf-8")

    dec_sk = Ed25519PrivateKey.from_private_bytes(bytes([3]) * 32)
    dec_auth = DecisionAuthority(
        tenant_id="t1",
        chain_id=11155111,
        registry_address="0x" + "1" * 40,
        public_key=dec_sk.public_key().public_bytes_raw().hex(),
        not_before=1,
        not_after=9999999999,
    )
    fake_verifier = MagicMock()
    fake_prover = SimpleNamespace(verifier=fake_verifier)
    base_spec = {
        "tenant_id": "t1",
        "artifacts_dir": str(tmp_path),
        "trusted_digest": "a" * 64,
        "bundle_path": str(tmp_path / "bundle.js"),
        "bundle_sha256": "b" * 64,
        "node_path": "/usr/bin/node",
        "sanctions_tree_path": str(sanctions_path),
        "decision_authority": dec_auth.model_dump(mode="json"),
        "decision_signing_key_hex": (bytes([3]) * 32).hex(),
    }
    with (
        patch("src.api.runtime_bootstrap.inspect_artifacts", return_value=MagicMock()),
        patch("src.api.runtime_bootstrap.PilotPairingVerifier.load", return_value=fake_verifier),
        patch("src.api.runtime_bootstrap.PilotProver.load", return_value=fake_prover),
    ):
        r_ver = load_declarative_runtimes({"PILOT_RUNTIME_CONFIG": json.dumps({"runtimes": [base_spec]})})
        assert (
            isinstance(r_ver["t1"], OperatorRuntime)
            and r_ver["t1"].prover is None
            and r_ver["t1"].sanctions is not None
        )
        prover_spec = {
            **base_spec,
            "enable_prover": True,
            "sanctions_tree_path": None,
            "decision_authority": None,
            "decision_signing_key_hex": None,
        }
        r_prov = load_declarative_runtimes({"PILOT_RUNTIME_CONFIG": json.dumps({"runtimes": [prover_spec]})})
        assert r_prov["t1"].prover is fake_prover and r_prov["t1"].decision_signer is None

        # Duplicate tenant & mismatched decision_authority/key
        with pytest.raises(ValueError, match="Duplicate"):
            load_declarative_runtimes({"PILOT_RUNTIME_CONFIG": json.dumps({"runtimes": [base_spec, base_spec]})})
        with pytest.raises(ValueError, match="provided together"):
            load_declarative_runtimes(
                {"PILOT_RUNTIME_CONFIG": json.dumps({"runtimes": [{**base_spec, "decision_signing_key_hex": None}]})}
            )


def test_main_lifespan_wires_sprint1_bootstrap_and_fail_closed(monkeypatch):
    base_env = {
        "PII_MASTER_KEY": "a" * 64,
        "CLEARPROOF_KMS_PROVIDER": "local",
        "PILOT_AUDIT_SIGNERS": json.dumps({"signers": [{"tenant_id": "t1", "ed25519_private_key_hex": ("11" * 32)}]}),
    }
    for k, v in base_env.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("PILOT_RUNTIME_CONFIG", raising=False)
    monkeypatch.delenv("PILOT_RUNTIME_FACTORY", raising=False)
    monkeypatch.delenv("PILOT_CUSTODY_INTEGRATIONS", raising=False)
    monkeypatch.delenv("PILOT_BILATERAL_SENDERS", raising=False)
    monkeypatch.delenv("PILOT_BILATERAL_FACTORY", raising=False)

    app = create_app()
    with TestClient(app):
        assert isinstance(app.state.key_provider, LocalKeyringProvider)
        assert "t1" in app.state.audit_checkpoint_signers
        assert app.state.custody_integrations is None
        assert app.state.bilateral_senders is None

    # Fail-closed startup errors for each new config surface
    for env_key, bad_val, err_match in [
        ("CLEARPROOF_KMS_PROVIDER", "unknown-kms", "KMS key provider"),
        ("JWT_PUBLIC_KEYS", "not-json", "authentication"),
        ("PILOT_AUDIT_SIGNERS", "not-json", "audit checkpoint signer"),
        ("PILOT_CUSTODY_INTEGRATIONS", "not-json", "custody integration"),
        ("PILOT_RUNTIME_CONFIG", "not-json", "declarative runtime"),
        ("PILOT_BILATERAL_SENDERS", "not-json", "bilateral endpoint"),
    ]:
        with monkeypatch.context() as mp:
            mp.setenv(env_key, bad_val)
            with pytest.raises(RuntimeError, match=err_match):
                with TestClient(create_app()):
                    pass

    # Merge PILOT_RUNTIME_CONFIG + PILOT_RUNTIME_FACTORY (and reject duplicate tenant)
    fake_rt_1 = OperatorRuntime(verifier=MagicMock())
    fake_rt_2 = OperatorRuntime(verifier=MagicMock())
    with (
        monkeypatch.context() as mp,
        patch("src.api.main.load_declarative_runtimes", return_value={"t1": fake_rt_1}),
        patch("src.api.main.load_operator_runtimes", new=AsyncMock(return_value={"t2": fake_rt_2})),
    ):
        mp.setenv("PILOT_RUNTIME_FACTORY", "mod:fn")
        app_merge = create_app()
        with TestClient(app_merge):
            assert set(app_merge.state.pilot_runtimes) == {"t1", "t2"}

    with (
        monkeypatch.context() as mp,
        patch("src.api.main.load_declarative_runtimes", return_value={"t1": fake_rt_1}),
        patch("src.api.main.load_operator_runtimes", new=AsyncMock(return_value={"t1": fake_rt_2})),
    ):
        mp.setenv("PILOT_RUNTIME_FACTORY", "mod:fn")
        with pytest.raises(RuntimeError, match="Duplicate runtime"):
            with TestClient(create_app()):
                pass


@pytest.mark.asyncio
async def test_pilot_transaction_append_worm_audit_unit():
    db = _FakeApiKeysDB()
    cipher = RecordCipher(_keyring(("v1", b"m" * 32)))
    principal = Principal(tenant_id="t1", actor_id="actor-1", roles=("events:ingest", "evidence:decrypt"))
    async with PilotStore(db, cipher, principal).transaction() as tx:
        receipt = await tx.append_worm_audit(
            event_type="policy_activated",
            transfer_ref="scope-1",
            occurred_at=1000,
            metadata={"revision": 1},
        )
    assert receipt["sequence"] == 1 and receipt["event_type"] == "policy_activated"
    assert len(db.worm_rows) == 1
