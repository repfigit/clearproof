"""Unit tests for Sprint 3: WORM audit, supervisor export, KMS, quorum, custody webhooks, SAR velocity."""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.adapters.custody_webhook import (
    CustodyWebhookBinding,
    CustodyWebhookError,
    CustodyWebhookPayload,
    CustodyWebhookVerifier,
)
from src.api.routes import audit as audit_route
from src.api.routes.proof import _transfers_last_24h
from src.auth.principal import Principal, TenantPrincipalDependency
from src.protocol.canonical import canonical_bytes
from src.protocol.root_quorum import (
    QuorumAttestedRoot,
    QuorumDisagreementError,
    QuorumError,
    RootQuorumPolicy,
    reconcile_quorum_candidates,
    sign_operator_attestation,
    verify_root_quorum,
)
from src.protocol.root_snapshot import RootAuthority, RootSnapshot, root_key_id
from src.reconciliation.events import TransferScope
from src.services.supervisor_export import (
    SupervisorExportService,
    _contains_forbidden_keys,
    redact_sar_metadata,
    verify_supervisor_pack,
)
from src.storage.key_provider import (
    EnvelopeCipher,
    KeyProvider,
    KeyProviderError,
    LocalKeyringProvider,
    WrappedDek,
)
from src.storage.keyring import KeyRing, KeyVersion
from src.storage.pilot_cipher import RecordCipher, RecordIntegrityError
from src.storage.worm_audit import (
    GENESIS_HASH,
    WormAuditAppendRequest,
    WormAuditLedger,
    sign_worm_checkpoint,
    verify_worm_checkpoint,
)


def _cipher() -> RecordCipher:
    return RecordCipher(KeyRing(KeyVersion("v1", b"w" * 32, 0)))


def _principal(tenant_id: str = "tenant-a") -> Principal:
    return Principal(
        tenant_id=tenant_id,
        actor_id="auditor-1",
        roles=("events:ingest", "evidence:read", "evidence:decrypt", "evidence:export"),
    )


class _FakeWormDB:
    """In-memory fake Database for deterministic unit testing of WormAuditLedger."""

    def __init__(self):
        self.is_ready = True
        self.rows: list[dict] = []

    @asynccontextmanager
    async def connection(self):
        db = self

        class _Cursor:
            def __init__(self):
                self._result = []

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def execute(self, sql, params=()):
                if "ORDER BY sequence DESC LIMIT 1" in sql:
                    tenant = params[0]
                    t_rows = [r for r in db.rows if r["tenant_id"] == tenant]
                    t_rows.sort(key=lambda r: r["sequence"], reverse=True)
                    self._result = t_rows[:1]
                elif "WHERE tenant_id = %s AND sequence > %s" in sql:
                    tenant, after_seq, limit = params
                    t_rows = [r for r in db.rows if r["tenant_id"] == tenant and r["sequence"] > after_seq]
                    t_rows.sort(key=lambda r: r["sequence"])
                    self._result = t_rows[:limit]
                elif sql.startswith("INSERT INTO pilot_worm_audit"):
                    keys = (
                        "tenant_id",
                        "sequence",
                        "entry_id",
                        "prev_hash",
                        "entry_hash",
                        "event_type",
                        "occurred_at",
                        "key_id",
                        "content_tag",
                        "nonce",
                        "ciphertext",
                    )
                    db.rows.append(dict(zip(keys, params)))

            async def fetchone(self):
                return self._result[0] if self._result else None

            async def fetchall(self):
                return list(self._result)

        class _Conn:
            @asynccontextmanager
            async def transaction(self):
                yield

            def cursor(self, **kwargs):
                return _Cursor()

            async def execute(self, sql, params=()):
                if sql.startswith("INSERT INTO pilot_worm_audit"):
                    keys = (
                        "tenant_id",
                        "sequence",
                        "entry_id",
                        "prev_hash",
                        "entry_hash",
                        "event_type",
                        "occurred_at",
                        "key_id",
                        "content_tag",
                        "nonce",
                        "ciphertext",
                    )
                    db.rows.append(dict(zip(keys, params)))

        yield _Conn()


# ---------------------------------------------------------------------------
# WORM audit ledger & Supervisor export unit tests
# ---------------------------------------------------------------------------


async def test_worm_audit_ledger_and_supervisor_export_full_branches():
    db = _FakeWormDB()
    ciph = _cipher()
    principal = _principal()
    ledger = WormAuditLedger(db, ciph, principal)
    signing_key = Ed25519PrivateKey.from_private_bytes(bytes([61]) * 32)
    wrong_key = Ed25519PrivateKey.from_private_bytes(bytes([62]) * 32)

    # Empty chain verification & checkpoint signing rejection
    empty_check = await ledger.verify_chain()
    assert empty_check["valid"] is True and empty_check["entry_count"] == 0
    with pytest.raises(ValueError, match="empty or corrupted"):
        await ledger.sign_checkpoint(signing_key, signed_at=1000)
    with pytest.raises(ValueError, match="Invalid audit range"):
        await ledger.list_entries(after_sequence=-1)

    # Append two entries (second includes forbidden SAR/PII keys inside nested dict & list)
    r1 = await ledger.append(
        WormAuditAppendRequest(
            event_type="proof-authorized",
            transfer_ref="tx-1",
            occurred_at=1000,
            metadata={"decision": "ALLOW", "nested": [{"note": "clean"}]},
        )
    )
    assert r1["sequence"] == 1 and r1["prev_hash"] == GENESIS_HASH

    r2 = await ledger.append(
        WormAuditAppendRequest(
            event_type="bilateral-accepted",
            transfer_ref="tx-1",
            occurred_at=1010,
            metadata={
                "outcome": "accepted",
                "sar_review_flag": True,
                "nested": [{"raw_pii": "secret", "ok": 1}],
            },
        )
    )
    assert r2["sequence"] == 2 and r2["prev_hash"] == r1["entry_hash"]

    check = await ledger.verify_chain()
    assert check["valid"] is True and check["entry_count"] == 2 and check["head_hash"] == r2["entry_hash"]

    # Checkpoint signing and verification (valid, wrong key, tampered signature)
    cp = await ledger.sign_checkpoint(signing_key, signed_at=1020)
    assert verify_worm_checkpoint(cp, signing_key.public_key()) is True
    assert verify_worm_checkpoint(cp, wrong_key.public_key()) is False
    bad_sig_cp = cp.model_copy(update={"signature": "0" * 128})
    assert verify_worm_checkpoint(bad_sig_cp, signing_key.public_key()) is False
    manual_cp = sign_worm_checkpoint(
        tenant_id="tenant-a",
        from_sequence=1,
        to_sequence=2,
        entry_count=2,
        head_hash=r2["entry_hash"],
        signed_at=1020,
        signing_key=signing_key,
    )
    assert verify_worm_checkpoint(manual_cp, signing_key.public_key()) is True

    # Redaction helpers
    cleaned, count = redact_sar_metadata({"a": 1, "sar_filed": True, "items": [{"originator_name": "Alice"}]})
    assert count == 2 and cleaned == {"a": 1, "items": [{}]}
    assert _contains_forbidden_keys([{"sar_review_flag": True}]) is True
    assert _contains_forbidden_keys({"ok": [1, "x"]}) is False

    # Supervisor export + offline verification
    exporter = SupervisorExportService(db, ciph, principal)
    with pytest.raises(ValueError, match="Invalid export timestamp"):
        await exporter.export_pack(signing_key, exported_at=-1)

    pack = await exporter.export_pack(signing_key, exported_at=1020)
    assert pack["supervision_summary"]["redacted_field_count"] == 2
    assert "raw_pii" not in json.dumps(pack)
    assert "sar_review_flag" not in json.dumps(pack)
    assert verify_supervisor_pack(pack, signing_key.public_key()) == {"valid": True, "reasons": []}

    # A partial export signs exactly its own range, so it still verifies offline.
    partial = await exporter.export_pack(signing_key, exported_at=1020, max_entries=1)
    assert len(partial["entries"]) == 1
    assert partial["checkpoint"]["to_sequence"] == 1 and partial["checkpoint"]["entry_count"] == 1
    assert partial["checkpoint"]["head_hash"] == r1["entry_hash"]
    assert verify_supervisor_pack(partial, signing_key.public_key()) == {"valid": True, "reasons": []}

    # The exporter never signs a range that does not start at the genesis entry.
    # (verify_chain is stubbed as valid so the listing guard itself is what refuses.)
    for listed in ([], [{**r2, "sequence": 2}]):
        with (
            patch.object(exporter._ledger, "verify_chain", AsyncMock(return_value={"valid": True, "entry_count": 2})),
            patch.object(exporter._ledger, "list_entries", AsyncMock(return_value=listed)) as listing,
        ):
            with pytest.raises(ValueError, match="empty or failed integrity"):
                await exporter.export_pack(signing_key, exported_at=1020)
            listing.assert_awaited_once()

    # Offline verification failure modes
    assert verify_supervisor_pack({"schema_version": "wrong"}, signing_key.public_key())["valid"] is False
    assert verify_supervisor_pack(
        {"schema_version": "clearproof-supervisor-evidence-pack-v1", "entries": []}, signing_key.public_key()
    )["reasons"] == ["malformed_pack"]

    p_bad_sum = copy.deepcopy(pack)
    p_bad_sum["checksums"]["entries_sha256"] = "0" * 64
    p_bad_sum["checksums"]["csv_sha256"] = "0" * 64
    res_bad_sum = verify_supervisor_pack(p_bad_sum, signing_key.public_key())
    assert "entries_checksum_mismatch" in res_bad_sum["reasons"]
    assert "csv_checksum_mismatch" in res_bad_sum["reasons"]

    p_sar = copy.deepcopy(pack)
    p_sar["entries"][0]["metadata"]["sar_review_flag"] = True
    assert "forbidden_sar_or_pii_key_present" in verify_supervisor_pack(p_sar, signing_key.public_key())["reasons"]

    p_bad_cp_model = copy.deepcopy(pack)
    p_bad_cp_model["checkpoint"] = {"bad": True}
    assert "invalid_checkpoint" in verify_supervisor_pack(p_bad_cp_model, signing_key.public_key())["reasons"]

    p_wrong_key = verify_supervisor_pack(pack, wrong_key.public_key())
    assert "invalid_checkpoint_signature" in p_wrong_key["reasons"]

    p_wrong_tenant = copy.deepcopy(pack)
    p_wrong_tenant["tenant_id"] = "other-tenant"
    assert "checkpoint_tenant_mismatch" in verify_supervisor_pack(p_wrong_tenant, signing_key.public_key())["reasons"]

    p_broken_chain = copy.deepcopy(pack)
    p_broken_chain["entries"][1]["prev_hash"] = "f" * 64
    assert "broken_hash_chain" in verify_supervisor_pack(p_broken_chain, signing_key.public_key())["reasons"]

    p_bad_entry_hash = copy.deepcopy(pack)
    p_bad_entry_hash["entries"][0]["event_type"] = "tampered"
    assert "entry_hash_mismatch" in verify_supervisor_pack(p_bad_entry_hash, signing_key.public_key())["reasons"]

    p_head_mismatch = copy.deepcopy(pack)
    p_head_mismatch["entries"][1]["entry_hash"] = "f" * 64
    assert "head_hash_mismatch" in verify_supervisor_pack(p_head_mismatch, signing_key.public_key())["reasons"]

    # Tampering a redacted entry (even with recomputed checksums) or CSV/summary fails pack_signature
    p_forged_redacted = copy.deepcopy(pack)
    p_forged_redacted["entries"][0]["actor_id"] = "forged-actor"
    p_forged_redacted["entries"][0]["metadata_redacted"] = True
    p_forged_redacted["checksums"]["entries_sha256"] = hashlib.sha256(
        canonical_bytes(p_forged_redacted["entries"])
    ).hexdigest()
    assert verify_supervisor_pack(p_forged_redacted, signing_key.public_key()) == {
        "valid": False,
        "reasons": ["invalid_pack_signature"],
    }

    p_missing_sig = copy.deepcopy(pack)
    p_missing_sig["pack_signature"] = "not-128-hex"
    assert verify_supervisor_pack(p_missing_sig, signing_key.public_key()) == {
        "valid": False,
        "reasons": ["invalid_pack_signature"],
    }

    p_bad_hex_sig = copy.deepcopy(pack)
    p_bad_hex_sig["pack_signature"] = pack["pack_signature"].upper()
    assert verify_supervisor_pack(p_bad_hex_sig, signing_key.public_key()) == {
        "valid": False,
        "reasons": ["invalid_pack_signature"],
    }

    p_noncanonical_summary = copy.deepcopy(pack)
    p_noncanonical_summary["supervision_summary"]["bad"] = 1.5
    assert verify_supervisor_pack(p_noncanonical_summary, signing_key.public_key()) == {
        "valid": False,
        "reasons": ["invalid_pack_signature"],
    }

    # Tampered row inside ledger breaks verify_chain & blocks export_pack
    # 1) Tamper entry_hash inside sealed payload
    orig_row = db.rows[0]
    opened = ciph.open(
        "tenant-a",
        "worm-audit",
        orig_row["entry_id"],
        {
            "revision": orig_row["sequence"],
            "key_id": orig_row["key_id"],
            "content_tag": orig_row["content_tag"],
            "nonce": orig_row["nonce"],
            "ciphertext": orig_row["ciphertext"],
        },
    )
    tampered_body = {**opened, "event_type": "tampered-event"}
    resealed = ciph.seal("tenant-a", "worm-audit", orig_row["entry_id"], orig_row["sequence"], tampered_body)
    db.rows[0] = {**orig_row, **resealed}
    broken1 = await ledger.verify_chain()
    assert broken1["valid"] is False and broken1["first_broken_sequence"] == 1
    with pytest.raises(ValueError, match="empty or failed integrity"):
        await exporter.export_pack(signing_key, exported_at=1020)

    # 2) Break prev_hash linkage directly
    tampered_prev = {**opened, "prev_hash": "9" * 64}
    resealed_prev = ciph.seal("tenant-a", "worm-audit", orig_row["entry_id"], orig_row["sequence"], tampered_prev)
    db.rows[0] = {**orig_row, **resealed_prev}
    broken2 = await ledger.verify_chain()
    assert broken2["valid"] is False and broken2["first_broken_sequence"] == 1


def test_audit_routes_http_end_to_end_and_error_mappings(monkeypatch):
    db = _FakeWormDB()
    ciph = _cipher()
    principal = _principal()
    signing_key = Ed25519PrivateKey.from_private_bytes(bytes([63]) * 32)
    monkeypatch.setattr(audit_route, "audit_time", lambda: 2000)

    app = FastAPI()
    app.state.db = db
    app.state.record_cipher = ciph
    app.state.audit_checkpoint_signers = {principal.tenant_id: signing_key}
    app.dependency_overrides[TenantPrincipalDependency] = lambda: principal
    app.dependency_overrides[audit_route.pilot_audit_limiter] = lambda: None
    app.include_router(audit_route.router)

    client = TestClient(app)
    entry_body = {
        "event_type": "policy-activated",
        "transfer_ref": "tx-route-1",
        "occurred_at": 1990,
        "metadata": {"sar_review_flag": False, "policy_rev": 2},
    }

    # Append, verify, export (both empty body and explicit max_entries)
    assert client.post("/pilot/audit/append", json=entry_body).status_code == 201
    r_ver = client.post("/pilot/audit/verify")
    assert r_ver.status_code == 200 and r_ver.json()["valid"] is True
    r_exp1 = client.post("/pilot/audit/export")
    assert r_exp1.status_code == 200 and r_exp1.json()["supervision_summary"]["redacted_field_count"] == 1
    r_exp2 = client.post("/pilot/audit/export", json={"max_entries": 10})
    assert r_exp2.status_code == 200

    # Query params & invalid JSON -> 422
    assert client.post("/pilot/audit/append?x=1", json=entry_body).status_code == 422
    assert client.post("/pilot/audit/append", content=b"{").status_code == 422
    assert client.post("/pilot/audit/verify?x=1").status_code == 422
    assert client.post("/pilot/audit/export?x=1").status_code == 422
    assert client.post("/pilot/audit/export", content=b"{").status_code == 422

    # Service errors mapped to 422 / 503
    with patch.object(WormAuditLedger, "append", side_effect=ValueError("bad")):
        assert client.post("/pilot/audit/append", json=entry_body).status_code == 422
    with patch.object(WormAuditLedger, "verify_chain", side_effect=RecordIntegrityError("bad")):
        assert client.post("/pilot/audit/verify").status_code == 503
    with patch.object(SupervisorExportService, "export_pack", side_effect=ValueError("empty")):
        assert client.post("/pilot/audit/export").status_code == 422
    with patch.object(SupervisorExportService, "export_pack", side_effect=RecordIntegrityError("bad")):
        assert client.post("/pilot/audit/export").status_code == 503

    # Missing signer, DB, cipher -> 503
    app.state.audit_checkpoint_signers = {}
    assert client.post("/pilot/audit/export").status_code == 503
    app.state.audit_checkpoint_signers = {principal.tenant_id: signing_key}
    app.state.record_cipher = None
    assert client.post("/pilot/audit/verify").status_code == 503
    app.state.record_cipher = ciph
    app.state.db = None
    assert client.post("/pilot/audit/verify").status_code == 503

    monkeypatch.undo()
    assert isinstance(audit_route.audit_time(), int) and audit_route.audit_time() > 0


# ---------------------------------------------------------------------------
# Pluggable KMS KeyProvider & EnvelopeCipher unit tests
# ---------------------------------------------------------------------------


def test_local_keyring_provider_and_envelope_cipher():
    v1 = KeyVersion("v1", b"1" * 32, 0)
    v2 = KeyVersion("v2", b"2" * 32, 100)
    sign_key = Ed25519PrivateKey.from_private_bytes(bytes([71]) * 32)

    p_v1 = LocalKeyringProvider(KeyRing(v1), signing_keys={"k1": sign_key})
    assert isinstance(p_v1, KeyProvider)
    assert p_v1.provider_id == "local-keyring" and p_v1.active_key_id == "v1"

    # Signing & public key
    sig = p_v1.sign_bytes("k1", b"hello")
    sign_key.public_key().verify(sig, b"hello")
    assert p_v1.public_key_bytes("k1") == sign_key.public_key().public_bytes_raw()
    with pytest.raises(KeyProviderError, match="Signing key is unavailable"):
        p_v1.sign_bytes("missing", b"hello")
    with pytest.raises(KeyProviderError, match="Signing key is unavailable"):
        p_v1.public_key_bytes("missing")

    # Bad DEK size on wrap
    with pytest.raises(KeyProviderError, match="exactly 32 bytes"):
        p_v1.wrap_dek(b"short", aad=b"aad")

    # Seal under v1, rotate keyring to v2 (retaining v1 for decrypt), open & rewrap to v2
    cipher_v1 = EnvelopeCipher(p_v1)
    aad = b"tenant-a|rec-1"
    env_v1 = cipher_v1.seal({"secret": "value"}, aad=aad)
    assert env_v1.wrapped_dek.kek_version == "v1"
    assert cipher_v1.open(env_v1, aad=aad) == {"secret": "value"}

    p_v2 = LocalKeyringProvider(KeyRing(v2, (v1,)))
    cipher_v2 = EnvelopeCipher(p_v2)
    assert cipher_v2.open(env_v1, aad=aad) == {"secret": "value"}
    env_v2 = cipher_v2.rewrap(env_v1, aad=aad)
    assert env_v2.wrapped_dek.kek_version == "v2"
    assert env_v2.data_ciphertext_b64 == env_v1.data_ciphertext_b64
    assert cipher_v2.open(env_v2, aad=aad) == {"secret": "value"}

    # Error branches: wrong AAD, wrong provider, unknown KEK, bad DEK length, tampered ciphertext, non-dict JSON
    with pytest.raises(KeyProviderError, match="Failed to unwrap"):
        cipher_v2.open(env_v2, aad=b"wrong-aad")
    with pytest.raises(KeyProviderError, match="different KeyProvider"):
        p_v2.unwrap_dek(env_v2.wrapped_dek.model_copy(update={"provider_id": "other-kms"}), aad=aad)
    p_v2_only = LocalKeyringProvider(KeyRing(v2))
    with pytest.raises(KeyProviderError, match="Unknown KEK version"):
        p_v2_only.unwrap_dek(env_v1.wrapped_dek, aad=aad)

    # Simulate bad unwrapped DEK length (16 bytes wrapped directly)
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    kek = p_v1._derive_kek(v1.key_bytes, "v1")
    bad_dek_wrapped = WrappedDek(
        provider_id="local-keyring",
        kek_version="v1",
        nonce_b64=base64.b64encode(b"n" * 12).decode(),
        ciphertext_b64=base64.b64encode(AESGCM(kek).encrypt(b"n" * 12, b"x" * 16, aad)).decode(),
    )
    with pytest.raises(KeyProviderError, match="invalid length"):
        p_v1.unwrap_dek(bad_dek_wrapped, aad=aad)

    with pytest.raises(TypeError, match="KeyProvider"):
        EnvelopeCipher("not-a-provider")

    # Tampered data ciphertext
    tampered_data = env_v1.model_copy(update={"data_ciphertext_b64": base64.b64encode(b"0" * 32).decode()})
    with pytest.raises(KeyProviderError, match="decryption or integrity"):
        cipher_v1.open(tampered_data, aad=aad)

    # Non-dict JSON payload inside valid envelope
    dek = p_v1.unwrap_dek(env_v1.wrapped_dek, aad=aad)
    non_dict_ct = AESGCM(dek).encrypt(b"m" * 12, b"[1,2,3]", aad)
    non_dict_env = env_v1.model_copy(
        update={
            "data_nonce_b64": base64.b64encode(b"m" * 12).decode(),
            "data_ciphertext_b64": base64.b64encode(non_dict_ct).decode(),
        }
    )
    with pytest.raises(KeyProviderError, match="JSON object"):
        cipher_v1.open(non_dict_env, aad=aad)


# ---------------------------------------------------------------------------
# N-of-M multi-operator sanctions & issuer root quorum unit tests
# ---------------------------------------------------------------------------


def test_root_quorum_policy_verification_and_disagreement():
    now = 1788650100
    keys = [Ed25519PrivateKey.from_private_bytes(bytes([80 + i]) * 32) for i in range(4)]
    auths = [
        RootAuthority(
            public_key=k.public_key().public_bytes_raw().hex(),
            tenant_id="tenant-a",
            chain_id=31337,
            registry_address="0x" + "1" * 40,
            kinds=("sanctions-root", "issuance-root"),
            issuer_dids=("did:web:issuer.example",),
            not_before=now - 1000,
            not_after=now + 3600,
        )
        for k in keys[:3]
    ]
    policy = RootQuorumPolicy(
        tenant_id="tenant-a",
        chain_id=31337,
        registry_address="0x" + "1" * 40,
        kind="sanctions-root",
        threshold=2,
        max_staleness_seconds=600,
        authorities=tuple(auths),
    )

    # Policy validation errors
    with pytest.raises(ValueError, match="cannot exceed"):
        RootQuorumPolicy(**{**policy.model_dump(), "threshold": 4})
    with pytest.raises(ValueError, match="strict majority"):
        RootQuorumPolicy(**{**policy.model_dump(), "threshold": 1})
    with pytest.raises(ValueError, match="strict majority"):
        RootQuorumPolicy(**{**policy.model_dump(), "threshold": 1, "authorities": (auths[0], auths[1])})
    with pytest.raises(ValueError, match="Duplicate operator key"):
        RootQuorumPolicy(**{**policy.model_dump(), "authorities": (auths[0], auths[0])})
    wrong_scope_auth = auths[0].model_copy(update={"tenant_id": "other-tenant"})
    with pytest.raises(ValueError, match="scope does not match"):
        RootQuorumPolicy(**{**policy.model_dump(), "threshold": 1, "authorities": (wrong_scope_auth,)})

    snap1 = RootSnapshot(
        tenant_id="tenant-a",
        chain_id=31337,
        registry_address="0x" + "1" * 40,
        kind="sanctions-root",
        root="12345",
        tree_depth=20,
        source_digest="a" * 64,
        revision=1,
        issued_at=now - 60,
        expires_at=now + 3600,
        key_id=root_key_id(keys[0].public_key().public_bytes_raw()),
    )
    att0 = sign_operator_attestation(snap1, keys[0], signed_at=now - 30)
    att1 = sign_operator_attestation(snap1, keys[1], signed_at=now - 20)
    att_unknown = sign_operator_attestation(snap1, keys[3], signed_at=now - 10)
    att_bad_sig = att1.model_copy(update={"signature": "0" * 128})

    # 2-of-3 quorum passes (even when accompanied by an unknown operator)
    bundle_ok = QuorumAttestedRoot(snapshot=snap1, attestations=(att0, att1, att_unknown))
    assert verify_root_quorum(bundle_ok, policy, now=now).root == "12345"

    # Bad clock, scope mismatch, staleness, duplicate operator, compromised/expired, insufficient quorum
    with pytest.raises(QuorumError, match="clock"):
        verify_root_quorum(bundle_ok, policy, now=-1)
    bad_scope_snap = snap1.model_copy(update={"tenant_id": "other-tenant"})
    with pytest.raises(QuorumError, match="scope"):
        verify_root_quorum(QuorumAttestedRoot(snapshot=bad_scope_snap, attestations=(att0,)), policy, now=now)
    with pytest.raises(QuorumError, match="stale"):
        verify_root_quorum(bundle_ok, policy, now=now + 1000)
    with pytest.raises(QuorumError, match="Duplicate operator"):
        verify_root_quorum(QuorumAttestedRoot(snapshot=snap1, attestations=(att0, att0)), policy, now=now)
    with pytest.raises(QuorumError, match="Insufficient valid"):
        verify_root_quorum(QuorumAttestedRoot(snapshot=snap1, attestations=(att0, att_bad_sig)), policy, now=now)

    # Compromised operator is skipped -> drops below threshold
    compromised_policy = RootQuorumPolicy(
        **{
            **policy.model_dump(),
            "authorities": (auths[0].model_copy(update={"compromised_at": now - 100}), auths[1], auths[2]),
        }
    )
    with pytest.raises(QuorumError, match="Insufficient valid"):
        verify_root_quorum(bundle_ok, compromised_policy, now=now)

    # Consensus reconciliation & disagreement halt
    with pytest.raises(QuorumError, match="At least one"):
        reconcile_quorum_candidates([], policy, now=now)
    assert reconcile_quorum_candidates([bundle_ok, bundle_ok], policy, now=now).root == "12345"

    snap2 = snap1.model_copy(update={"root": "99999"})
    bundle_conflict = QuorumAttestedRoot(
        snapshot=snap2,
        attestations=(
            sign_operator_attestation(snap2, keys[1], signed_at=now - 10),
            sign_operator_attestation(snap2, keys[2], signed_at=now - 10),
        ),
    )
    with pytest.raises(QuorumDisagreementError) as exc:
        reconcile_quorum_candidates([bundle_ok, bundle_conflict], policy, now=now)
    assert exc.value.conflicting_roots == ("12345", "99999")

    # signed_at is outside the signature: authority validity uses the signed snapshot's issued_at.
    # keys[1] only became an authority after snap1 was issued; a forged signed_at must not rescue it.
    late_policy = RootQuorumPolicy(
        **{
            **policy.model_dump(),
            "authorities": (auths[0], auths[1].model_copy(update={"not_before": now - 30}), auths[2]),
        }
    )
    forged = QuorumAttestedRoot(
        snapshot=snap1,
        attestations=(att0, sign_operator_attestation(snap1, keys[1], signed_at=now - 10)),
    )
    with pytest.raises(QuorumError, match=r"Insufficient valid operator attestations \(1 < 2\)"):
        verify_root_quorum(forged, late_policy, now=now)
    # Rewriting signed_at (before not_before, or in the future) does not change the outcome.
    for signed_at in (0, now + 999_999):
        rewritten = QuorumAttestedRoot(
            snapshot=snap1,
            attestations=tuple(a.model_copy(update={"signed_at": signed_at}) for a in (att0, att1)),
        )
        assert verify_root_quorum(rewritten, policy, now=now).root == "12345"


# ---------------------------------------------------------------------------
# Custody webhook adapter & live 24h velocity SAR tests
# ---------------------------------------------------------------------------


def test_custody_webhook_verifier_ed25519_and_hmac():
    now = 1788650200
    scope = TransferScope(
        tenant_id="tenant-a",
        transfer_id="tx-cust-1",
        chain_id="31337",
        registry_address="0x" + "1" * 40,
    )
    binding = CustodyWebhookBinding(
        provider="bitgo",
        scope=scope,
        source_id="bitgo-src",
        provider_transfer_id="bg-tx-99",
        asset_id="eip155:1/erc20:0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
    )
    payload_dict = {
        "schema_version": "clearproof-custody-webhook-v1",
        "provider": "bitgo",
        "event_id": "evt-1",
        "provider_transfer_id": "bg-tx-99",
        "asset_id": binding.asset_id,
        "sequence": 1,
        "status": "CONFIRMED",
        "occurred_at": now - 5,
    }
    raw = json.dumps(payload_dict, separators=(",", ":")).encode("utf-8")

    # Payload validation for unknown status
    with pytest.raises(ValueError, match="Unsupported custody status"):
        CustodyWebhookPayload(**{**payload_dict, "status": "MYSTERY"})

    # Verifier init validation
    with pytest.raises(ValueError, match="signature scheme"):
        CustodyWebhookVerifier(scheme="rsa", key_bytes=b"k" * 32)
    with pytest.raises(ValueError, match="at least 32 bytes"):
        CustodyWebhookVerifier(scheme="hmac-sha256", key_bytes=b"short")
    with pytest.raises(ValueError, match="32 bytes"):
        CustodyWebhookVerifier(scheme="ed25519", key_bytes=b"k" * 40)
    with pytest.raises(ValueError, match="max_age_seconds"):
        CustodyWebhookVerifier(scheme="hmac-sha256", key_bytes=b"k" * 32, max_age_seconds=0)

    # HMAC-SHA256 happy path + wrong sig
    hmac_key = b"h" * 32
    v_hmac = CustodyWebhookVerifier(scheme="hmac-sha256", key_bytes=hmac_key)
    msg = b"clearproof/custody-webhook/v1\0" + str(now).encode() + b"\0" + raw
    sig_hmac = hmac.new(hmac_key, msg, hashlib.sha256).hexdigest()
    evt = v_hmac.verify(raw, signature_hex=sig_hmac, timestamp=now, binding=binding, now=now)
    assert evt.dimension == "custody" and evt.state == "completed"

    with pytest.raises(CustodyWebhookError, match="HMAC-SHA256"):
        v_hmac.verify(raw, signature_hex="0" * 64, timestamp=now, binding=binding, now=now)

    # Ed25519 happy path + error branches
    ed_priv = Ed25519PrivateKey.from_private_bytes(bytes([91]) * 32)
    v_ed = CustodyWebhookVerifier(scheme="ed25519", key_bytes=ed_priv.public_key().public_bytes_raw())
    sig_ed = ed_priv.sign(msg).hex()
    evt_ed = v_ed.verify(raw, signature_hex=sig_ed, timestamp=now, binding=binding, now=now)
    assert evt_ed.state == "completed"

    with pytest.raises(CustodyWebhookError, match="Ed25519"):
        v_ed.verify(raw, signature_hex="0" * 128, timestamp=now, binding=binding, now=now)
    with pytest.raises(CustodyWebhookError, match="Missing webhook signature"):
        v_ed.verify(raw, signature_hex="", timestamp=now, binding=binding, now=now)
    with pytest.raises(CustodyWebhookError, match="Malformed webhook signature"):
        v_ed.verify(raw, signature_hex="zzzz", timestamp=now, binding=binding, now=now)
    with pytest.raises(CustodyWebhookError, match="payload size"):
        v_ed.verify(b"", signature_hex=sig_ed, timestamp=now, binding=binding, now=now)
    with pytest.raises(CustodyWebhookError, match="stale or future"):
        v_ed.verify(raw, signature_hex=sig_ed, timestamp=now - 1000, binding=binding, now=now)

    bad_json_raw = b"{not-json"
    bad_json_sig = ed_priv.sign(b"clearproof/custody-webhook/v1\0" + str(now).encode() + b"\0" + bad_json_raw).hex()
    with pytest.raises(CustodyWebhookError, match="JSON payload"):
        v_ed.verify(bad_json_raw, signature_hex=bad_json_sig, timestamp=now, binding=binding, now=now)

    wrong_binding = binding.model_copy(update={"provider_transfer_id": "other-tx"})
    with pytest.raises(CustodyWebhookError, match="does not match configured transfer binding"):
        v_ed.verify(raw, signature_hex=sig_ed, timestamp=now, binding=wrong_binding, now=now)


async def test_transfers_last_24h_velocity_helper():
    assert await _transfers_last_24h(None, "0xabc") == 0
    assert await _transfers_last_24h(SimpleNamespace(is_ready=False), "0xabc") == 0

    def _db_returning(row, *, fail=False):
        class _Cur:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def execute(self, sql, params):
                if fail:
                    raise RuntimeError("db err")

            async def fetchone(self):
                return row

        class _Conn:
            def cursor(self):
                return _Cur()

        class _DB:
            is_ready = True

            @asynccontextmanager
            async def connection(self):
                yield _Conn()

        return _DB()

    assert await _transfers_last_24h(_db_returning((7,)), "0xabc") == 7
    assert await _transfers_last_24h(_db_returning(None), "0xabc") == 0
    assert await _transfers_last_24h(_db_returning((1,), fail=True), "0xabc") == 0
