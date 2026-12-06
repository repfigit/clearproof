"""Regression tests for Track D peer-audit MEDIUM findings (W1-#5, W1-#6, W1-#9, W1-#10, W2-#4)."""

from __future__ import annotations

import asyncio
import copy
import csv
import io
import json
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.auth.principal import Principal
from src.protocol.bridges.pilot_bilateral import (
    LocalBilateralCounterparty,
    build_pilot_request,
    validate_bilateral_authorization_signals,
)
from src.protocol.bridges.taip10_bridge import TAIP10Bridge
from src.protocol.bridges.trp_pilot import (
    BilateralProtocolError,
    build_trp_pilot_payload,
    sign_bilateral_request,
    sign_bilateral_response,
    verify_and_open_bilateral_request,
)
from src.protocol.canonical import record_digest
from src.registry.poseidon import BN254_SCALAR_FIELD
from src.services.bilateral_transport import (
    MAX_BILATERAL_RESPONSE_BYTES,
    BilateralReceiverConfig,
    BilateralReceiverService,
    BilateralSenderConfig,
    BilateralSendRequest,
    BilateralTransportError,
    BilateralTransportService,
)
from src.services.supervisor_export import (
    ALLOWED_EXPORT_METADATA_KEYS,
    CALLER_EXPORT_METADATA_KEYS,
    FORBIDDEN_EXPORT_KEYS,
    SYSTEM_EXPORT_METADATA_KEYS,
    SupervisorExportService,
    _csv_safe_cell,
    _render_csv,
    redact_sar_metadata,
    verify_supervisor_pack,
)
from src.storage.worm_audit import (
    WormAuditAppendRequest,
    WormAuditLedger,
    append_worm_entry_on_conn,
    compute_worm_entry_hash,
)
from tests.unit.test_audit_kms_quorum_custody import _cipher, _FakeWormDB, _principal
from tests.unit.test_bilateral_interop import _make_bilateral_bundle, _make_fake_events

# ---------------------------------------------------------------------------
# W1-#5 & W1-#6: Allowlist supervisor export, transfer_ref, & CSV neutralization
# ---------------------------------------------------------------------------


async def test_w1_5_and_w1_6_allowlist_export_transfer_ref_and_csv_neutralization():
    assert ALLOWED_EXPORT_METADATA_KEYS.isdisjoint(FORBIDDEN_EXPORT_KEYS)
    assert "reason" not in SYSTEM_EXPORT_METADATA_KEYS
    assert "reason" not in CALLER_EXPORT_METADATA_KEYS
    assert "credential_id" not in SYSTEM_EXPORT_METADATA_KEYS
    assert "credential_id" not in CALLER_EXPORT_METADATA_KEYS

    # W1-#5: WormAuditAppendRequest rejects free-form / PII / formula transfer_ref
    for bad_ref in (
        "Alice Smith wire #1",
        "=SUM(A1:A2)",
        "+cmd|' /C calc'!A0",
        "-2+3",
        "@SUM(1,2)",
        "\t=1",
        "alice@example.com",
        "UPPERCASE-REF",
    ):
        with pytest.raises(ValueError):
            WormAuditAppendRequest(event_type="external_review_note", transfer_ref=bad_ref, occurred_at=1000)

    # Valid structured transfer_refs remain accepted (opaque IDs, hex digests, kind:chain_id)
    for ok_ref in ("tx-1", "a" * 64, "sanctions-root:11155111", "ref.001_v2"):
        req = WormAuditAppendRequest(event_type="external_review_note", transfer_ref=ok_ref, occurred_at=1000)
        assert req.transfer_ref == ok_ref

    # W1-#5: redact_sar_metadata strict caller schema strips unknown keys, caller-supplied hex IDs/DIDs,
    # invalid types, and nested containers; only closed-set outcome enums and positive integer revisions survive.
    cleaned_caller, removed_caller = redact_sar_metadata(
        {
            "outcome": "ALLOW",
            "policy_digest": "a" * 64,
            "event_id": "b" * 64,
            "issuer_did": "did:web:issuer.example",
            "delegated_by": "admin-1",
            "revision": 2,
            "reason": "SAR filed for Alice Smith",
            "sar_case_id": "SAR-2026-001",
            "customer_ssn": "123-45-6789",
            "credential_id": "c" * 64,
            "recipient_key_id": {"nested": "sneaky"},
        },
        allowed_keys=CALLER_EXPORT_METADATA_KEYS,
        strict_caller_schema=True,
    )
    assert cleaned_caller == {
        "outcome": "ALLOW",
        "revision": 2,
    }
    assert removed_caller == 9
    bad_caller, bad_removed = redact_sar_metadata(
        {"outcome": "free-text-sar", "revision": True},
        allowed_keys=CALLER_EXPORT_METADATA_KEYS,
        strict_caller_schema=True,
    )
    assert bad_caller == {} and bad_removed == 2
    sys_clean, sys_removed = redact_sar_metadata(
        {"kind": "sanctions-root", "conflicting_roots": ["123", "not-a-scalar"], "delegated_by": {"nested": 1}},
        allowed_keys=SYSTEM_EXPORT_METADATA_KEYS,
        system_schema=True,
    )
    assert sys_clean == {"kind": "sanctions-root"} and sys_removed == 2
    sys_ok, sys_ok_removed = redact_sar_metadata(
        {"kind": "sanctions-root", "conflicting_roots": ["123", "456"], "reason_code": "sanctions_hit"},
        allowed_keys=SYSTEM_EXPORT_METADATA_KEYS,
        system_schema=True,
    )
    assert (
        sys_ok == {"kind": "sanctions-root", "conflicting_roots": ["123", "456"], "reason_code": "sanctions_hit"}
        and sys_ok_removed == 0
    )
    sys_bad_reason, sys_bad_reason_removed = redact_sar_metadata(
        {"reason_code": "alice-smith-custom-code"},
        allowed_keys=SYSTEM_EXPORT_METADATA_KEYS,
        system_schema=True,
    )
    assert sys_bad_reason == {} and sys_bad_reason_removed == 1

    # W1-#6: _csv_safe_cell neutralizes all OWASP formula prefixes including after leading whitespace
    assert _csv_safe_cell("") == ""
    assert _csv_safe_cell(42) == 42
    assert _csv_safe_cell("tx-1") == "tx-1"
    for dangerous in ("=1+1", "+1+1", "-1+1", "@SUM(1,2)", "\t=1", "\r=1", "\n=1", "  =HYPERLINK(1)"):
        safe = _csv_safe_cell(dangerous)
        assert safe == "'" + dangerous

    # Full export_pack: system entry omits free-form `reason`, caller non-digest transfer_ref is pseudonymized,
    # legacy free-form transfer_ref is pseudonymized, and formula-prefixed actor_id is neutralized in CSV.
    db = _FakeWormDB()
    ciph = _cipher()
    principal = _principal()
    ledger = WormAuditLedger(db, ciph, principal)
    signing_key = Ed25519PrivateKey.from_private_bytes(bytes([71]) * 32)

    async with db.connection() as conn:
        e0 = await append_worm_entry_on_conn(
            conn,
            ciph,
            principal,
            WormAuditAppendRequest(
                event_type="policy_activated",
                transfer_ref="a" * 64,
                occurred_at=995,
                metadata={"policy_digest": "b" * 64, "revision": 1},
            ),
            origin="system",
        )
        e1 = await append_worm_entry_on_conn(
            conn,
            ciph,
            principal,
            WormAuditAppendRequest(
                event_type="root_quorum_halt_cleared",
                transfer_ref="sanctions-root:11155111",
                occurred_at=1000,
                metadata={"kind": "sanctions-root", "reason": "caller-supplied-free-text-secret"},
            ),
            origin="system",
        )
        e1b = await append_worm_entry_on_conn(
            conn,
            ciph,
            principal,
            WormAuditAppendRequest(
                event_type="transfer_event_ingested",
                transfer_ref="f" * 64,
                occurred_at=1005,
                metadata={"dimension": "counterparty", "state": "accepted", "provenance": "bilateral"},
            ),
            origin="system",
        )
        e1c = await append_worm_entry_on_conn(
            conn,
            ciph,
            principal,
            WormAuditAppendRequest(
                event_type="root_quorum_disagreement_halt",
                transfer_ref="sanctions-root:11155111",
                occurred_at=1006,
                metadata={"kind": "sanctions-root", "conflicting_root_count": 2, "conflicting_roots": ["11", "22"]},
            ),
            origin="system",
        )
        e1d = await append_worm_entry_on_conn(
            conn,
            ciph,
            principal,
            WormAuditAppendRequest(
                event_type="credential_enrolled",
                transfer_ref="e" * 64,
                occurred_at=1007,
                metadata={"issuer_did": "did:web:issuer.example"},
            ),
            origin="system",
        )
        e1e = await append_worm_entry_on_conn(
            conn,
            ciph,
            principal,
            WormAuditAppendRequest(
                event_type="wallet_ownership_verified",
                transfer_ref="1" * 64,
                occurred_at=1008,
                metadata={"method": "eoa", "credential_id": "d" * 64},
            ),
            origin="system",
        )

    e2 = await ledger.append(
        WormAuditAppendRequest(
            event_type="external_review_note",
            transfer_ref="alice-smith-wire-42",
            occurred_at=1010,
            metadata={
                "outcome": "ALLOW",
                "sar_case_id": "SAR-SECRET-99",
                "reason": "must-strip-on-caller",
                "policy_digest": "not-a-hex-digest",
                "event_id": "9" * 64,
            },
        )
    )

    legacy_meta = {"outcome": "ALLOW", "notes": "legacy raw note"}
    legacy_ref = "=cmd|' /C calc'!A0 Alice"
    legacy_actor = '=HYPERLINK("https://evil.example")'
    legacy_hash = compute_worm_entry_hash(
        tenant_id=principal.tenant_id,
        sequence=8,
        prev_hash=e2["entry_hash"],
        event_type="legacy_note",
        actor_id=legacy_actor,
        transfer_ref=legacy_ref,
        occurred_at=1020,
        metadata=legacy_meta,
    )
    legacy_entry_id = record_digest(
        "clearproof/worm-audit-id/v1",
        {"tenant_id": principal.tenant_id, "sequence": 8, "entry_hash": legacy_hash},
    )
    legacy_body = {
        "schema_version": "clearproof-worm-entry-v1",
        "tenant_id": principal.tenant_id,
        "sequence": 8,
        "entry_id": legacy_entry_id,
        "prev_hash": e2["entry_hash"],
        "entry_hash": legacy_hash,
        "entry_origin": "legacy",
        "event_type": "legacy_note",
        "actor_id": legacy_actor,
        "transfer_ref": legacy_ref,
        "occurred_at": 1020,
        "metadata": legacy_meta,
    }
    sealed = ciph.seal(principal.tenant_id, "worm-audit", legacy_entry_id, 8, legacy_body)
    db.rows.append(
        {
            "tenant_id": principal.tenant_id,
            "sequence": 8,
            "entry_id": legacy_entry_id,
            "prev_hash": e2["entry_hash"],
            "entry_hash": legacy_hash,
            "event_type": "legacy_note",
            "occurred_at": 1020,
            **sealed,
        }
    )

    exporter = SupervisorExportService(db, ciph, principal)
    pack = await exporter.export_pack(signing_key, exported_at=1030)
    assert verify_supervisor_pack(pack, signing_key.public_key()) == {"valid": True, "reasons": []}

    assert pack["entries"][0]["entry_hash"] == e0["entry_hash"]
    assert pack["entries"][0]["metadata"] == {"policy_digest": "b" * 64, "revision": 1}
    assert pack["entries"][0]["metadata_redacted"] is False

    # root_quorum_halt_cleared: `reason` stripped AND non-digest ref pseudonymized
    assert pack["entries"][1]["entry_hash"] == e1["entry_hash"]
    assert pack["entries"][1]["metadata"] == {"kind": "sanctions-root"}
    assert pack["entries"][1]["transfer_ref"] == f"ref:{e1['entry_id'][:16]}"
    assert pack["entries"][1]["metadata_redacted"] is True

    # Externally supplied 64-hex transfer_id on system transfer_event_ingested is STILL pseudonymized by provenance
    assert pack["entries"][2]["transfer_ref"] == f"ref:{e1b['entry_id'][:16]}"
    assert pack["entries"][2]["metadata_redacted"] is True

    # System root_quorum_disagreement_halt preserves trusted kind:chain_id scope ref unredacted
    assert pack["entries"][3]["entry_hash"] == e1c["entry_hash"]
    assert pack["entries"][3]["transfer_ref"] == "sanctions-root:11155111"
    assert pack["entries"][3]["metadata_redacted"] is False

    # Externally supplied 64-hex credential_nonce on credential_enrolled is ALSO pseudonymized
    assert pack["entries"][4]["transfer_ref"] == f"ref:{e1d['entry_id'][:16]}"
    assert pack["entries"][4]["metadata"] == {"issuer_did": "did:web:issuer.example"}
    assert pack["entries"][4]["metadata_redacted"] is True

    # Externally supplied 64-hex credential_nonce on wallet_ownership_verified metadata is stripped,
    # while the server-generated attestation nonce transfer_ref and verification method survive.
    assert pack["entries"][5]["entry_hash"] == e1e["entry_hash"]
    assert pack["entries"][5]["transfer_ref"] == "1" * 64
    assert pack["entries"][5]["metadata"] == {"method": "eoa"}
    assert pack["entries"][5]["metadata_redacted"] is True

    assert pack["entries"][6]["transfer_ref"] == f"ref:{e2['entry_id'][:16]}"
    assert pack["entries"][6]["metadata"] == {"outcome": "ALLOW"}
    assert pack["entries"][6]["metadata_redacted"] is True

    assert pack["entries"][7]["transfer_ref"] == f"ref:{legacy_entry_id[:16]}"
    assert pack["entries"][7]["metadata"] == {"outcome": "ALLOW"}
    assert pack["entries"][7]["metadata_redacted"] is True
    assert pack["supervision_summary"]["redacted_field_count"] == 12

    dumped = json.dumps(pack)
    for secret in (
        "caller-supplied-free-text-secret",
        "f" * 64,
        "e" * 64,
        "d" * 64,
        "9" * 64,
        "alice-smith-wire-42",
        "SAR-SECRET-99",
        "must-strip-on-caller",
        "legacy raw note",
        "calc'!A0",
    ):
        assert secret not in dumped

    parsed_csv = list(csv.DictReader(io.StringIO(pack["csv"])))
    assert parsed_csv[7]["actor_id"] == "'" + legacy_actor
    assert parsed_csv[7]["transfer_ref"] == f"ref:{legacy_entry_id[:16]}"

    # Direct _render_csv also neutralizes formula-prefixed transfer_ref as defense in depth
    direct_csv = _render_csv(
        [
            {
                "sequence": 1,
                "entry_id": "e1",
                "entry_origin": "caller",
                "event_type": "+evt",
                "actor_id": "@actor",
                "transfer_ref": "  =SUM(1,2)",
                "occurred_at": 1000,
                "entry_hash": "a" * 64,
            }
        ]
    )
    direct_row = list(csv.DictReader(io.StringIO(direct_csv)))[0]
    assert direct_row["event_type"] == "'+evt"
    assert direct_row["actor_id"] == "'@actor"
    assert direct_row["transfer_ref"] == "'  =SUM(1,2)"


# ---------------------------------------------------------------------------
# W1-#10: Bilateral receivers & TAIP-10 validate pilot-transfer-v3 signals
# ---------------------------------------------------------------------------


def _rebind_bilateral_signals(bundle: dict[str, Any], *, signals: Any, receipt_overrides: dict[str, Any] | None = None):
    record = copy.deepcopy(bundle["record"])
    record["signals"] = signals
    envelope_digest = record_digest("clearproof/pilot-envelope/v1", record["recipient_envelope"])
    auth_req = {k: record[k] for k in build_trp_pilot_payload(record, bundle["receipt"])["authorization_request"]}
    proof_id = record_digest("clearproof/authorized-proof/v1", {**auth_req, "envelope_digest": envelope_digest})
    receipt_body = {k: v for k, v in bundle["receipt"].items() if k != "receipt_id"}
    receipt_body["proof_id"] = proof_id
    if receipt_overrides:
        receipt_body.update(receipt_overrides)
    receipt_id = record_digest("clearproof/local-authorization/v1", receipt_body)
    receipt = {**receipt_body, "receipt_id": receipt_id}
    record["decision_attestation"] = (
        bundle["decision_signer"].sign(receipt_body, bundle["context"]).model_dump(mode="json")
    )
    return record, receipt


def test_w1_10_bilateral_receivers_and_taip10_validate_public_signals():
    b = _make_bilateral_bundle()
    now = b["now"]
    valid_signals = list(b["record"]["signals"])

    # Direct validator happy path
    assert validate_bilateral_authorization_signals(valid_signals, receipt=b["receipt"], context=b["context"]) == tuple(
        valid_signals
    )

    bad_signal_cases = [
        valid_signals[:7],  # wrong length
        [*valid_signals[:7], str(BN254_SCALAR_FIELD)],  # >= BN254 scalar field
        ["01", *valid_signals[1:]],  # non-canonical leading zero
        [*valid_signals[:3], "0", *valid_signals[4:]],  # zero nullifier
        [*valid_signals[:3], "2", *valid_signals[4:]],  # mismatched nullifier vs receipt
        [*valid_signals[:4], str(b["context"].evaluated_at + 1), *valid_signals[5:]],  # evaluated_at mismatch
        [*valid_signals[:5], str(b["receipt"]["expires_at"] - 1), *valid_signals[6:]],  # expires_at mismatch
        [*valid_signals[:6], "999999", valid_signals[7]],  # domain_chain_id mismatch
        [*valid_signals[:7], "12345"],  # domain_registry mismatch
    ]

    private_keys = {b["recipient_key_id"]: b["recipient_hpke_priv"]}
    local_counterparty = LocalBilateralCounterparty(
        transfer=b["transfer"],
        context=b["context"],
        decision_trust=b["decision_trust"],
        information_trust=b["information_trust"],
        recipient_trust=b["recipient_trust"],
        private_keys=private_keys,
    )

    for bad_signals in bad_signal_cases:
        rec, rcpt = _rebind_bilateral_signals(b, signals=bad_signals)
        # TRP-v3 receiver rejects
        trp_req = sign_bilateral_request(
            build_trp_pilot_payload(rec, rcpt),
            sender_did=b["sender_did"],
            recipient_did=b["recipient_did"],
            sent_at=now,
            signing_key=b["sender_key"],
        )
        with pytest.raises(BilateralProtocolError):
            verify_and_open_bilateral_request(
                trp_req,
                peer_trust=b["receiver_trust"],
                transfer=b["transfer"],
                context=b["context"],
                decision_trust=b["decision_trust"],
                information_trust=b["information_trust"],
                recipient_trust=b["recipient_trust"],
                private_keys=private_keys,
                expected_recipient_did=b["recipient_did"],
                now=now,
            )

        # Local bilateral counterparty rejects
        local_req = build_pilot_request(rec, rcpt)
        with pytest.raises(ValueError, match="Invalid local bilateral"):
            local_counterparty.receive(local_req, now=now)

    # Also test proof lifetime > 300s even if receipt["expires_at"] matches signals[5]
    overlong_expiry = b["context"].evaluated_at + 301
    overlong_signals = [*valid_signals[:5], str(overlong_expiry), *valid_signals[6:]]
    rec_long, rcpt_long = _rebind_bilateral_signals(
        b, signals=overlong_signals, receipt_overrides={"expires_at": overlong_expiry}
    )
    with pytest.raises(ValueError, match="public signals"):
        validate_bilateral_authorization_signals(overlong_signals, receipt=rcpt_long, context=b["context"])
    with pytest.raises(ValueError, match="Invalid local bilateral"):
        local_counterparty.receive(build_pilot_request(rec_long, rcpt_long), now=now)

    # TAIP-10 VP builder and verifier validate public signals shape, lifetime, and optional receipt/context bindings
    taip10 = TAIP10Bridge()
    with pytest.raises(ValueError):
        taip10.build_pilot_verifiable_presentation(
            receipt=b["receipt"],
            authorization_request={**b["record"], "signals": ["not-a-scalar"] * 8},
            originator_vasp_did=b["sender_did"],
        )
    with pytest.raises(ValueError, match="Invalid pilot-transfer-v3 public signals"):
        taip10.build_pilot_verifiable_presentation(
            receipt=b["receipt"],
            authorization_request={**b["record"], "signals": [*valid_signals[:3], "0", *valid_signals[4:]]},
            originator_vasp_did=b["sender_did"],
        )

    vp = taip10.build_pilot_verifiable_presentation(
        receipt=b["receipt"],
        authorization_request=b["record"],
        originator_vasp_did=b["sender_did"],
        signing_key=b["sender_key"],
    )
    sender_pub = b["sender_key"].public_key()
    assert taip10.verify_verifiable_presentation_signature(vp, sender_pub) is True
    assert (
        taip10.verify_verifiable_presentation(
            vp, sender_pub, receipt=b["receipt"], context=b["context"], authorization_request=b["record"]
        )
        is True
    )
    # Authorization verification requires non-None receipt, context, and authorization_request
    with pytest.raises(TypeError):
        taip10.verify_verifiable_presentation(vp, sender_pub)  # type: ignore[call-arg]
    assert (
        taip10.verify_verifiable_presentation(
            vp,
            sender_pub,
            receipt=None,  # type: ignore[arg-type]
            context=None,
            authorization_request=None,  # type: ignore[arg-type]
        )
        is False
    )
    assert (
        taip10.verify_verifiable_presentation(
            vp,
            sender_pub,
            receipt=b["receipt"],
            context=b["context"],
            authorization_request={},
        )
        is False
    )
    bad_vp_mutations = [
        lambda p: p.__setitem__("verifiableCredential", []),
        lambda p: p["verifiableCredential"][0].__setitem__("credentialSubject", "not-dict"),
        lambda p: p["verifiableCredential"][0]["credentialSubject"].__setitem__("proof_profile", "legacy"),
        lambda p: p["verifiableCredential"][0]["credentialSubject"].__setitem__("public_signals", ["bad"] * 8),
        lambda p: p["verifiableCredential"][0]["credentialSubject"].__setitem__(
            "public_signals", [*valid_signals[:3], "0", *valid_signals[4:]]
        ),
    ]
    for mutate in bad_vp_mutations:
        mutated = copy.deepcopy(vp)
        mutate(mutated)
        resigned = taip10.sign_verifiable_presentation(mutated, b["sender_key"])
        assert taip10.verify_verifiable_presentation_signature(resigned, sender_pub) is False
        assert (
            taip10.verify_verifiable_presentation(
                resigned, sender_pub, receipt=b["receipt"], context=b["context"], authorization_request=b["record"]
            )
            is False
        )

    # Substituting a projection/root signal or proof_digest in a validly signed VP is rejected against retained auth
    for sub_mutate in (
        lambda p: p["verifiableCredential"][0]["credentialSubject"].__setitem__(
            "public_signals", ["999", *valid_signals[1:]]
        ),
        lambda p: p["verifiableCredential"][0]["credentialSubject"].__setitem__("proof_digest", "0" * 64),
    ):
        sub_vp = copy.deepcopy(vp)
        sub_mutate(sub_vp)
        resigned_sub = taip10.sign_verifiable_presentation(sub_vp, b["sender_key"])
        assert (
            taip10.verify_verifiable_presentation(
                resigned_sub, sender_pub, receipt=b["receipt"], context=b["context"], authorization_request=b["record"]
            )
            is False
        )

    wrong_receipt = {**b["receipt"], "receipt_id": "0" * 64}
    assert (
        taip10.verify_verifiable_presentation(
            vp, sender_pub, receipt=wrong_receipt, context=b["context"], authorization_request=b["record"]
        )
        is False
    )
    wrong_nullifier_receipt = {**b["receipt"], "nullifier": "0" * 64}
    assert (
        taip10.verify_verifiable_presentation(
            vp, sender_pub, receipt=wrong_nullifier_receipt, context=b["context"], authorization_request=b["record"]
        )
        is False
    )

    from src.services.interop_bridge import UnifiedBilateralAdapter

    adapter = UnifiedBilateralAdapter()
    assert (
        adapter.verify_taip10_presentation(
            vp,
            public_key=sender_pub,
            receipt=b["receipt"],
            context=b["context"],
            authorization_request=b["record"],
        )
        is True
    )


# ---------------------------------------------------------------------------
# W1-#9 & W2-#4: Streaming response cap, total deadline, post-HTTP clock & skew
# ---------------------------------------------------------------------------


def _make_sender_harness(b: dict[str, Any], transport: httpx.AsyncBaseTransport, **cfg_overrides: Any):
    a_principal = Principal(
        tenant_id=b["transfer"].tenant_id,
        actor_id="vasp-a-sender",
        roles=("events:ingest", "evidence:read", "evidence:decrypt"),
    )
    events = _make_fake_events(
        a_principal,
        {
            ("receipt", b["receipt_id"]): {k: v for k, v in b["receipt"].items() if k != "receipt_id"},
            ("proof", b["receipt"]["proof_id"]): b["record"],
        },
    )
    cfg = BilateralSenderConfig(
        sender_did=b["sender_did"],
        signing_key=b["sender_key"],
        peer_trust=b["sender_trust"],
        source_id="trp-bilateral-a",
        http_transport=transport,
        **cfg_overrides,
    )
    return BilateralTransportService(events, cfg), events


async def test_w1_9_streaming_response_cap_and_total_deadline():
    b = _make_bilateral_bundle()
    now = b["now"]
    send_req = BilateralSendRequest(
        receipt_id=b["receipt_id"],
        delivery_id="deliv-w1-9",
        source_sequence=1,
        recipient_did=b["recipient_did"],
    )

    # Config validation for timeout_seconds and max_clock_skew_seconds
    dummy_transport = httpx.MockTransport(lambda _r: httpx.Response(200, content=b"{}"))
    for bad_timeout in (0, -1.0, float("inf"), float("nan"), True):
        with pytest.raises(ValueError, match="timeout_seconds"):
            _make_sender_harness(b, dummy_transport, timeout_seconds=bad_timeout)
    for bad_skew in (-1, 301, True):
        with pytest.raises(ValueError, match="max_clock_skew_seconds"):
            _make_sender_harness(b, dummy_transport, max_clock_skew_seconds=bad_skew)
        with pytest.raises(ValueError, match="max_clock_skew_seconds"):
            BilateralReceiverService(
                BilateralReceiverConfig(
                    recipient_did=b["recipient_did"],
                    signing_key=b["recipient_sign_key"],
                    peer_trust=b["receiver_trust"],
                    decision_trust=b["decision_trust"],
                    information_trust=b["information_trust"],
                    recipient_trust=b["recipient_trust"],
                    private_keys={b["recipient_key_id"]: b["recipient_hpke_priv"]},
                    source_id="trp-bilateral-b",
                    transfer=b["transfer"],
                    context=b["context"],
                    max_clock_skew_seconds=bad_skew,
                )
            )

    # 0. Compressed responses (Content-Encoding: gzip) are rejected immediately without decompressing
    class _GzipBombStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield b"\x1f\x8bcompressed"

    svc_gzip, _ = _make_sender_harness(
        b,
        httpx.MockTransport(
            lambda _r: httpx.Response(200, headers={"Content-Encoding": "gzip"}, stream=_GzipBombStream())
        ),
    )
    with pytest.raises(BilateralProtocolError, match="Compressed bilateral counterparty responses"):
        await svc_gzip.send(send_req, now=now)

    # 0b. Eagerly-buffered oversized response without Content-Length header also rejected
    eager_oversized = httpx.Response(200, content=b"x" * (MAX_BILATERAL_RESPONSE_BYTES + 1))
    eager_oversized.headers.pop("content-length", None)
    svc_eager_over, _ = _make_sender_harness(b, httpx.MockTransport(lambda _r: eager_oversized))
    with pytest.raises(BilateralProtocolError, match="Invalid bilateral counterparty response payload"):
        await svc_eager_over.send(send_req, now=now)

    # 1. Invalid / negative / oversized Content-Length rejected immediately before reading stream
    for bad_cl in ("not-an-int", "-5", str(MAX_BILATERAL_RESPONSE_BYTES + 1)):
        svc, _ = _make_sender_harness(
            b, httpx.MockTransport(lambda _r, cl=bad_cl: httpx.Response(200, headers={"Content-Length": cl}))
        )
        with pytest.raises(BilateralProtocolError, match="Invalid bilateral counterparty response payload"):
            await svc.send(send_req, now=now)

    # 2. Chunked stream without Content-Length aborts immediately once ceiling is crossed (never buffers full stream)
    chunks_yielded = 0

    class _OversizedStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            nonlocal chunks_yielded
            for _ in range(64):
                chunks_yielded += 1
                yield b"x" * 8192

    svc_over, _ = _make_sender_harness(
        b, httpx.MockTransport(lambda _r: httpx.Response(200, stream=_OversizedStream()))
    )
    with pytest.raises(BilateralProtocolError, match="Invalid bilateral counterparty response payload"):
        await svc_over.send(send_req, now=now)
    # 65536 / 8192 = 8 chunks; must abort on the 9th chunk rather than consuming all 64
    assert chunks_yielded == 9

    # 3. Slow trickle stream hits total asyncio.timeout deadline even though each chunk is tiny
    class _SlowTrickleStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            for _ in range(20):
                await asyncio.sleep(0.02)
                yield b" "

    svc_slow, _ = _make_sender_harness(
        b, httpx.MockTransport(lambda _r: httpx.Response(200, stream=_SlowTrickleStream())), timeout_seconds=0.05
    )
    with pytest.raises(BilateralTransportError, match="HTTP delivery failed"):
        await svc_slow.send(send_req, now=now)

    # 4. Slow HPKE discovery is bounded by the same total timeout_seconds deadline
    class _SlowDiscovery:
        async def resolve_hpke_public_key(self, _did: str) -> bytes:
            await asyncio.sleep(0.2)
            return b"\x00" * 32

    svc_disc, _ = _make_sender_harness(b, dummy_transport, discovery_client=_SlowDiscovery(), timeout_seconds=0.03)
    with pytest.raises(BilateralTransportError, match="HTTP delivery failed"):
        await svc_disc.send(send_req, now=now)

    # 5. Valid streamed raw response under 64 KiB completes cleanly
    def _stream_ok(http_req: httpx.Request) -> httpx.Response:
        inbound = json.loads(http_req.content)
        signed = sign_bilateral_response(
            request_id=inbound["request_id"],
            receipt_id=b["receipt_id"],
            responder_did=b["recipient_did"],
            sender_did=b["sender_did"],
            responded_at=now,
            outcome="accepted",
            reason="verified-bilateral-evidence",
            signing_key=b["recipient_sign_key"],
        )
        raw = signed.canonical_bytes()

        class _ChunkedOk(httpx.AsyncByteStream):
            async def __aiter__(self):
                yield raw[:32]
                yield raw[32:]

        return httpx.Response(200, stream=_ChunkedOk())

    svc_ok_stream, _ = _make_sender_harness(b, httpx.MockTransport(_stream_ok))
    assert (await svc_ok_stream.send(send_req, now=now))["outcome"] == "accepted"


async def test_w2_4_post_http_response_clock_and_bounded_clock_skew():
    b = _make_bilateral_bundle()
    now = b["now"]

    # Peer trust rejects out-of-range max_clock_skew_seconds and timestamps >= peer.not_after
    payload = build_trp_pilot_payload(b["record"], b["receipt"])
    req = sign_bilateral_request(
        payload, sender_did=b["sender_did"], recipient_did=b["recipient_did"], sent_at=now, signing_key=b["sender_key"]
    )
    with pytest.raises(BilateralProtocolError):
        b["receiver_trust"].verify_request(req, now=now, max_clock_skew_seconds=-1)
    with pytest.raises(BilateralProtocolError):
        b["receiver_trust"].verify_request(req, now=now, max_clock_skew_seconds=301)

    # Receiver accepts freshly authorized receipt when sender clock is +3s ahead of receiver clock (symmetric skew)
    receiver = BilateralReceiverService(
        BilateralReceiverConfig(
            recipient_did=b["recipient_did"],
            signing_key=b["recipient_sign_key"],
            peer_trust=b["receiver_trust"],
            decision_trust=b["decision_trust"],
            information_trust=b["information_trust"],
            recipient_trust=b["recipient_trust"],
            private_keys={b["recipient_key_id"]: b["recipient_hpke_priv"]},
            source_id="trp-bilateral-b",
            transfer=b["transfer"],
            context=b["context"],
        )
    )
    fresh_req = sign_bilateral_request(
        payload,
        sender_did=b["sender_did"],
        recipient_did=b["recipient_did"],
        sent_at=now,
        signing_key=b["sender_key"],
    )
    resp_symmetric = await receiver.receive(fresh_req, now=now - 3)
    assert resp_symmetric.outcome == "accepted"

    # Receiver still rejects when sender is ahead by more than max_clock_skew_seconds (+10s > 5s)
    with pytest.raises(BilateralProtocolError, match="outside active peer"):
        await receiver.receive(fresh_req, now=now - 10)

    # Receiver never extends receipt expiry even with skew allowance
    with pytest.raises(BilateralProtocolError, match="invalid or expired"):
        await receiver.receive(fresh_req, now=b["receipt"]["expires_at"])

    # Invalid skew values fail closed on DecisionTrustStore and InformationTrustStore
    with pytest.raises(ValueError):
        b["decision_trust"].verify(
            b["record"]["decision_attestation"],
            {k: v for k, v in b["receipt"].items() if k != "receipt_id"},
            b["context"],
            verified_at=now,
            max_clock_skew_seconds=301,
        )
    with pytest.raises(ValueError):
        b["information_trust"].verify(
            b["record"]["information_approval"],
            b"x",
            b["transfer"],
            b["context"],
            credential_id=b["record"]["credential_id"],
            now=now,
            max_clock_skew_seconds=-1,
        )

    # Skew allowance NEVER crosses a configured compromise cutoff: a signed timestamp at/after
    # compromised_at is rejected even when local `now` is still just before compromised_at.
    from src.protocol.bridges.trp_pilot import BilateralPeerTrustStore
    from src.protocol.decision_attestation import DecisionTrustStore
    from src.protocol.information_approval import InformationTrustStore

    comp_peer = b["sender_peer"].model_copy(update={"compromised_at": now})
    comp_peer_store = BilateralPeerTrustStore([comp_peer])
    with pytest.raises(BilateralProtocolError, match="outside active peer"):
        comp_peer_store.verify_request(fresh_req, now=now - 2, max_clock_skew_seconds=5)

    comp_dec_auth = b["decision_signer"].authority.model_copy(update={"compromised_at": now})
    with pytest.raises(ValueError, match="not trusted"):
        DecisionTrustStore([comp_dec_auth]).verify(
            b["record"]["decision_attestation"],
            {k: v for k, v in b["receipt"].items() if k != "receipt_id"},
            b["context"],
            verified_at=now - 2,
            max_clock_skew_seconds=5,
        )

    orig_info_auth = list(b["fx"]["profile"].information_authorities)[0]
    info_signed_at = b["record"]["information_approval"]["approval"]["signed_at"]
    comp_info_auth = orig_info_auth.model_copy(update={"compromised_at": info_signed_at})
    with pytest.raises(ValueError, match="outside current payload authority"):
        InformationTrustStore([comp_info_auth]).verify_attestation(
            b["record"]["information_approval"],
            b["transfer"],
            b["context"],
            credential_id=b["record"]["credential_id"],
            decision_at=info_signed_at - 2,
            verified_at=info_signed_at - 2,
            max_clock_skew_seconds=5,
        )

    far_future_req = sign_bilateral_request(
        payload,
        sender_did=b["sender_did"],
        recipient_did=b["recipient_did"],
        sent_at=now + 20,
        signing_key=b["sender_key"],
    )
    with pytest.raises(BilateralProtocolError, match="outside active peer"):
        await receiver.receive(far_future_req, now=now)

    # Helper mock transport returning a signed response with caller-chosen responded_at
    def _transport_at(responded_at: int) -> httpx.MockTransport:
        def _handler(http_req: httpx.Request) -> httpx.Response:
            inbound = json.loads(http_req.content)
            signed = sign_bilateral_response(
                request_id=inbound["request_id"],
                receipt_id=b["receipt_id"],
                responder_did=b["recipient_did"],
                sender_did=b["sender_did"],
                responded_at=responded_at,
                outcome="accepted",
                reason="verified-bilateral-evidence",
                signing_key=b["recipient_sign_key"],
            )
            return httpx.Response(200, content=signed.canonical_bytes())

        return httpx.MockTransport(_handler)

    # 1. Peer response crosses a 2-second boundary during HTTP RTT -> succeeds using response_clock
    svc_rtt, events_rtt = _make_sender_harness(b, _transport_at(now + 2), max_clock_skew_seconds=0)
    res_rtt = await svc_rtt.send(
        BilateralSendRequest(
            receipt_id=b["receipt_id"],
            delivery_id="deliv-rtt-1",
            source_sequence=1,
            recipient_did=b["recipient_did"],
        ),
        now=now,
        response_clock=lambda: now + 2,
    )
    assert res_rtt["outcome"] == "accepted"
    rtt_call = events_rtt._prepare_ingestion.call_args
    assert rtt_call.args[0].occurred_at == now + 2
    assert rtt_call.kwargs["now"] == now + 2

    # 2. Peer clock is 3s ahead of post-HTTP received_at (within default 5s skew) -> succeeds & clamps occurred_at
    svc_skew, events_skew = _make_sender_harness(b, _transport_at(now + 4))
    res_skew = await svc_skew.send(
        BilateralSendRequest(
            receipt_id=b["receipt_id"],
            delivery_id="deliv-skew-1",
            source_sequence=1,
            recipient_did=b["recipient_did"],
        ),
        now=now,
        response_clock=lambda: now + 1,
    )
    assert res_skew["outcome"] == "accepted"
    skew_call = events_skew._prepare_ingestion.call_args
    assert skew_call.args[0].occurred_at == now + 1
    assert skew_call.kwargs["now"] == now + 1
    assert skew_call.kwargs["evidence"][0]["response"]["responded_at"] == now + 4

    # 2b. Responder clock slightly behind sender `now` (e.g. right after source activation valid_from == now):
    #     local SourceEvent.occurred_at clamps to `now` while preserving exact signed responded_at in evidence.
    svc_behind, events_behind = _make_sender_harness(b, _transport_at(now - 3))
    res_behind = await svc_behind.send(
        BilateralSendRequest(
            receipt_id=b["receipt_id"],
            delivery_id="deliv-behind-1",
            source_sequence=1,
            recipient_did=b["recipient_did"],
        ),
        now=now,
        response_clock=lambda: now + 1,
    )
    assert res_behind["outcome"] == "accepted"
    behind_call = events_behind._prepare_ingestion.call_args
    assert behind_call.args[0].occurred_at == now
    assert behind_call.kwargs["now"] == now + 1
    assert behind_call.kwargs["evidence"][0]["response"]["responded_at"] == now - 3

    # 3. Excessive forward peer skew (+20s) is still rejected fail-closed
    svc_far, _ = _make_sender_harness(b, _transport_at(now + 20))
    with pytest.raises(BilateralProtocolError, match="outside active peer"):
        await svc_far.send(
            BilateralSendRequest(
                receipt_id=b["receipt_id"],
                delivery_id="deliv-far-1",
                source_sequence=1,
                recipient_did=b["recipient_did"],
            ),
            now=now,
            response_clock=lambda: now + 1,
        )

    # 4. Regressing or non-integer response_clock fails closed
    svc_bad_clk, _ = _make_sender_harness(b, _transport_at(now))
    for bad_clk in (lambda: now - 1, lambda: "not-int"):
        with pytest.raises(BilateralProtocolError, match="Invalid bilateral response clock"):
            await svc_bad_clk.send(
                BilateralSendRequest(
                    receipt_id=b["receipt_id"],
                    delivery_id="deliv-bad-clk",
                    source_sequence=1,
                    recipient_did=b["recipient_did"],
                ),
                now=now,
                response_clock=bad_clk,
            )


def test_w1_7_root_quorum_and_single_authority_valid_until_cutoffs():
    from src.protocol.root_quorum import (
        QuorumAttestedRoot,
        RootQuorumPolicy,
        sign_operator_attestation,
        verify_root_quorum_with_validity,
    )
    from src.protocol.root_snapshot import RootAuthority, RootSnapshot, RootTrustStore, sign_root

    now = 1788650000
    keys = [Ed25519PrivateKey.generate() for _ in range(3)]
    reg = "0x" + "11" * 20
    snap = RootSnapshot(
        tenant_id="tenant-a",
        chain_id=11155111,
        registry_address=reg,
        kind="sanctions-root",
        root="123456789",
        tree_depth=20,
        source_digest="aa" * 32,
        revision=1,
        issued_at=now,
        expires_at=now + 3600,
        key_id=RootAuthority(
            public_key=keys[0].public_key().public_bytes_raw().hex(),
            tenant_id="tenant-a",
            chain_id=11155111,
            registry_address=reg,
            kinds=("sanctions-root",),
            not_before=now,
            not_after=now + 7200,
        ).key_id,
    )
    # 1. Quorum loss cutoff (2-of-3): signer cutoffs [now+1000, now+120 (compromised_at), now+60 (not_after)]
    # -> at now+60 two signers remain; at now+120 only one remains, so exclusive valid_until == now + 120.
    auths = (
        RootAuthority(
            public_key=keys[0].public_key().public_bytes_raw().hex(),
            tenant_id="tenant-a",
            chain_id=11155111,
            registry_address=reg,
            kinds=("sanctions-root",),
            not_before=now,
            not_after=now + 1000,
        ),
        RootAuthority(
            public_key=keys[1].public_key().public_bytes_raw().hex(),
            tenant_id="tenant-a",
            chain_id=11155111,
            registry_address=reg,
            kinds=("sanctions-root",),
            not_before=now,
            not_after=now + 1000,
            compromised_at=now + 120,
        ),
        RootAuthority(
            public_key=keys[2].public_key().public_bytes_raw().hex(),
            tenant_id="tenant-a",
            chain_id=11155111,
            registry_address=reg,
            kinds=("sanctions-root",),
            not_before=now,
            not_after=now + 60,
        ),
    )
    bundle = QuorumAttestedRoot(
        snapshot=snap,
        attestations=tuple(sign_operator_attestation(snap, k, signed_at=now) for k in keys),
    )
    policy_loss = RootQuorumPolicy(
        tenant_id="tenant-a",
        chain_id=11155111,
        registry_address=reg,
        kind="sanctions-root",
        threshold=2,
        max_staleness_seconds=600,
        authorities=auths,
    )
    verified_snap, valid_until = verify_root_quorum_with_validity(bundle, policy_loss, now=now)
    assert verified_snap == snap and valid_until == now + 120

    # 2. Tighter max_staleness_seconds cutoff dominates quorum loss cutoff
    policy_stale = policy_loss.model_copy(update={"max_staleness_seconds": 30})
    _, stale_until = verify_root_quorum_with_validity(bundle, policy_stale, now=now)
    assert stale_until == now + 31

    # 3. Single-authority RootTrustStore.current_valid_until reflects scheduled compromised_at
    single_auth = RootAuthority(
        public_key=keys[0].public_key().public_bytes_raw().hex(),
        tenant_id="tenant-a",
        chain_id=11155111,
        registry_address=reg,
        kinds=("sanctions-root",),
        not_before=now,
        not_after=now + 7200,
        compromised_at=now + 45,
    )
    signed = sign_root(snap, keys[0])
    assert RootTrustStore([single_auth]).current_valid_until(signed, now=now) == now + 45
