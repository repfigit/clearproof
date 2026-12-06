"""Targeted unit tests for Peer Audit Track A HIGH fixes (W1-#1..#4, W2-#2)."""

from __future__ import annotations

from contextlib import asynccontextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import HTTPException

from src.api.config import AuthConfig, get_auth_config
from src.auth.principal import Principal, principal_from_claims
from src.protocol.canonical import record_digest
from src.protocol.discovery import DiscoveryClient
from src.reconciliation.events import SourceEvent, TransferScope
from src.services.bilateral_transport import (
    BilateralSenderConfig,
    BilateralSendRequest,
    BilateralTransportService,
)
from src.services.event_ingestion import EventAuthority, EventAuthorityError, EventIngestionService
from src.services.supervisor_export import SupervisorExportService, verify_supervisor_pack
from src.storage.keyring import KeyRing, KeyVersion
from src.storage.pilot import RecordConflict
from src.storage.pilot_cipher import RecordCipher
from src.storage.worm_audit import (
    WormAuditAppendRequest,
    WormAuditLedger,
    append_worm_entry_on_conn,
    is_reserved_system_event_type,
)
from tests.unit.test_audit_kms_quorum_custody import _FakeWormDB
from tests.unit.test_bilateral_interop import _make_bilateral_bundle, _make_fake_events

REGISTRY = "0x" + "1" * 40


def _cipher() -> RecordCipher:
    return RecordCipher(KeyRing(KeyVersion("v1", b"k" * 32, 0)))


def test_principal_delegable_actors_and_auth_config_env(monkeypatch):
    # Duplicate delegable_actors rejected
    with pytest.raises(ValueError, match="Duplicate authorization scope"):
        Principal(tenant_id="t1", actor_id="a1", roles=("tenant:admin",), delegable_actors=("bot", "bot"))

    # principal_from_claims rejects non-list delegable_actors or non-str delegated_by
    with pytest.raises(HTTPException):
        principal_from_claims(
            {"tenant_id": "t1", "actor_id": "a1", "roles": ["tenant:admin"], "delegable_actors": "bot"}
        )
    with pytest.raises(HTTPException):
        principal_from_claims({"tenant_id": "t1", "actor_id": "a1", "roles": ["tenant:admin"], "delegated_by": 123})

    p = principal_from_claims(
        {
            "tenant_id": "t1",
            "actor_id": "a1",
            "roles": ["tenant:admin"],
            "delegable_actors": ["bot-1"],
            "delegated_by": "root-admin",
        }
    )
    assert p.delegable_actors == ("bot-1",) and p.delegated_by == "root-admin"

    # AuthConfig parses API_KEY_DELEGABLE_ACTORS and SIWE_DELEGABLE_ACTORS
    cfg = AuthConfig.from_env({"API_KEY_DELEGABLE_ACTORS": "bot-1, bot-2", "SIWE_DELEGABLE_ACTORS": "bot-3"})
    assert cfg.api_key_delegable_actors == ("bot-1", "bot-2")
    assert cfg.siwe_delegable_actors == ("bot-3",)
    monkeypatch.setenv("API_KEY_DELEGABLE_ACTORS", "bot-x")
    monkeypatch.setenv("SIWE_DELEGABLE_ACTORS", "bot-y")
    cfg2 = get_auth_config(None)
    assert cfg2.api_key_delegable_actors == ("bot-x",) and cfg2.siwe_delegable_actors == ("bot-y",)


class _InMemoryEventsTx:
    def __init__(self, records: dict, event_index: dict[str, list[str]], worm: list[dict]):
        self.records = records
        self.event_index = event_index
        self.worm = worm

    async def get(self, kind: str, record_id: str):
        return self.records.get((kind, record_id))

    async def put(self, kind: str, record_id: str, value: dict):
        self.records[(kind, record_id)] = value
        return 1

    async def event_ids(self, scope_digest: str):
        return list(self.event_index.get(scope_digest, ()))

    async def index_event(self, identity: str, scope_digest: str, stream: str, sequence: int):
        self.event_index.setdefault(scope_digest, []).append(identity)

    async def append_worm_audit(self, *, event_type: str, transfer_ref: str, occurred_at: int, metadata=None):
        self.worm.append({"event_type": event_type, "transfer_ref": transfer_ref, "metadata": metadata or {}})


def _mem_event_service(principal: Principal, authorities: tuple[EventAuthority, ...]):
    records: dict = {}
    event_index: dict[str, list[str]] = {}
    worm: list[dict] = []

    svc = EventIngestionService(SimpleNamespace(), _cipher(), principal, authorities=authorities)

    @asynccontextmanager
    async def _tx():
        yield _InMemoryEventsTx(records, event_index, worm)

    svc.store = SimpleNamespace(transaction=_tx)
    return svc, records, event_index, worm


@pytest.mark.asyncio
async def test_event_ingestion_source_method_and_provenance_binding():
    scope = TransferScope(tenant_id="vasp-a", transfer_id="tx-1", chain_id="11155111", registry_address=REGISTRY)
    principal = Principal(
        tenant_id="vasp-a", actor_id="relay-1", roles=("events:ingest", "evidence:read", "evidence:decrypt")
    )

    # EventAuthority rejects duplicate methods and mixing internal with signed provider methods
    with pytest.raises(ValueError, match="Invalid event authority"):
        EventAuthority(
            tenant_id="vasp-a",
            chain_id="11155111",
            registry_address=REGISTRY,
            source_id="fb-src",
            actors=("relay-1",),
            dimensions=("custody",),
            methods=("fireblocks", "fireblocks"),
            valid_from=0,
            valid_until=5000,
        )
    with pytest.raises(ValueError, match="Invalid event authority"):
        EventAuthority(
            tenant_id="vasp-a",
            chain_id="11155111",
            registry_address=REGISTRY,
            source_id="fb-src",
            actors=("relay-1",),
            dimensions=("custody",),
            methods=("internal", "fireblocks"),
            valid_from=0,
            valid_until=5000,
        )

    # Cross-authority mixing of internal + signed provider on same source_id is rejected
    a_int = EventAuthority(
        tenant_id="vasp-a",
        chain_id="11155111",
        registry_address=REGISTRY,
        source_id="fb-src",
        actors=("relay-1",),
        dimensions=("custody",),
        methods=("internal",),
        valid_from=0,
        valid_until=5000,
    )
    a_fb = a_int.model_copy(update={"methods": ("fireblocks",)})
    with pytest.raises(ValueError, match="cannot mix internal and provider-signed"):
        EventIngestionService(SimpleNamespace(), _cipher(), principal, authorities=(a_int, a_fb))

    # Signed Fireblocks source rejects generic unsigned /pilot/events/ingest (method="internal")
    svc, records, _idx, worm = _mem_event_service(principal, (a_fb,))
    src_event = SourceEvent(
        scope=scope,
        source_id="fb-src",
        source_event_id="evt-1",
        source_sequence=1,
        dimension="custody",
        state="submitted",
        occurred_at=1000,
        evidence_digest="a" * 64,
    )
    with pytest.raises(EventAuthorityError):
        await svc.ingest(src_event, now=1000)

    # Unsupported method or signed method without evidence rejected
    with pytest.raises(ValueError, match="Unsupported event ingestion method"):
        await svc._ingest_with_evidence(src_event, now=1000, evidence=(), method="bogus")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="requires verified evidence"):
        await svc._ingest_with_evidence(src_event, now=1000, evidence=(), method="fireblocks")

    # Verified adapter ingestion succeeds and records provenance in ciphertext + WORM
    ev = {"schema_version": "clearproof-fireblocks-evidence-v1", "ok": True}
    res = await svc._ingest_with_evidence(src_event, now=1000, evidence=(ev,), method="fireblocks")
    assert res["duplicate"] is False
    assert records[("event", res["event_id"])]["provenance"] == "fireblocks"
    assert worm[-1]["metadata"]["provenance"] == "fireblocks"

    # Duplicate event with mismatched provenance raises RecordConflict
    records[("event", res["event_id"])]["provenance"] = "custody"
    with pytest.raises(RecordConflict, match="different content"):
        await svc._ingest_with_evidence(src_event, now=1000, evidence=(ev,), method="fireblocks")
    records[("event", res["event_id"])]["provenance"] = "fireblocks"

    # investigate() succeeds when provenance matches configured source authority
    report = await svc.investigate(scope, now=1005)
    assert report.scope_digest == scope.digest

    # Tampered/invalid provenance, missing evidence on signed provenance, or authority mismatch rejected in _load_events
    records[("event", res["event_id"])]["provenance"] = "unknown"
    with pytest.raises(ValueError, match="provenance is invalid"):
        await svc.investigate(scope, now=1005)

    records[("event", res["event_id"])]["provenance"] = "fireblocks"
    records[("event", res["event_id"])]["evidence_records"] = []
    with pytest.raises(ValueError, match="missing retained evidence"):
        await svc.investigate(scope, now=1005)

    records[("event", res["event_id"])]["provenance"] = "internal"
    with pytest.raises(ValueError, match="does not match configured source authority"):
        await svc.investigate(scope, now=1005)


@pytest.mark.asyncio
async def test_bilateral_send_blocks_unauthorized_actor_before_discovery_or_http():
    b = _make_bilateral_bundle()
    now = b["now"]
    a_principal = Principal(
        tenant_id=b["transfer"].tenant_id,
        actor_id="unauthorized-actor",
        roles=("events:ingest", "evidence:decrypt"),
    )
    a_records = {
        ("receipt", b["receipt_id"]): {k: v for k, v in b["receipt"].items() if k != "receipt_id"},
        ("proof", b["receipt"]["proof_id"]): b["record"],
    }
    a_events = _make_fake_events(a_principal, a_records)
    a_events.require_authority = MagicMock(side_effect=EventAuthorityError("denied"))

    discovery = MagicMock(spec=DiscoveryClient)
    discovery.resolve_hpke_public_key = AsyncMock(return_value=b["recipient_hpke_pub"])
    http_called = False

    def _transport(_req):
        nonlocal http_called
        http_called = True
        return httpx.Response(200, json={})

    scope = TransferScope(
        tenant_id=b["transfer"].tenant_id,
        transfer_id=b["transfer"].transfer_id,
        chain_id=b["context"].deployment_chain_id,
        registry_address=b["context"].deployment_address,
    )
    sender_cfg = BilateralSenderConfig(
        sender_did=b["sender_did"],
        signing_key=b["sender_key"],
        peer_trust=b["sender_trust"],
        source_id="bilat-out",
        scope=scope,
        discovery_client=discovery,
        http_transport=httpx.MockTransport(_transport),
    )
    svc = BilateralTransportService(a_events, sender_cfg)
    with pytest.raises(EventAuthorityError, match="denied"):
        await svc.send(
            BilateralSendRequest(
                receipt_id=b["receipt_id"],
                delivery_id="deliv-block-1",
                source_sequence=1,
                recipient_did=b["recipient_did"],
            ),
            now=now,
        )
    assert discovery.resolve_hpke_public_key.await_count == 0
    assert http_called is False


@pytest.mark.asyncio
async def test_worm_origin_reserved_types_delegated_attribution_and_paginated_verify():
    db = _FakeWormDB()
    ciph = _cipher()
    principal = Principal(
        tenant_id="tenant-a",
        actor_id="svc-bot",
        roles=("events:ingest", "evidence:read", "evidence:decrypt", "evidence:export"),
        delegated_by="admin-1",
    )
    ledger = WormAuditLedger(db, ciph, principal)

    # Reserved system event types blocked on caller append (both ledger.append and append_worm_entry_on_conn)
    assert is_reserved_system_event_type("authorization_consumed") is True
    assert is_reserved_system_event_type("authorization-consumed") is True
    with pytest.raises(ValueError, match="Reserved system audit event_type"):
        await ledger.append(
            WormAuditAppendRequest(event_type="authorization_consumed", transfer_ref="tx-1", occurred_at=1000)
        )
    async with db.connection() as conn:
        with pytest.raises(ValueError, match="Reserved system audit event_type"):
            await append_worm_entry_on_conn(
                conn,
                ciph,
                principal,
                WormAuditAppendRequest(event_type="root_quorum_published", transfer_ref="tx-1", occurred_at=1000),
                origin="caller",
            )

    # Append 5 valid entries (mix of system and caller) and verify delegated_by attribution + multi-page verify
    async with db.connection() as conn:
        sys_rec = await append_worm_entry_on_conn(
            conn,
            ciph,
            principal,
            WormAuditAppendRequest(event_type="authorization_consumed", transfer_ref="tx-sys", occurred_at=1000),
            origin="system",
        )
    assert sys_rec["entry_origin"] == "system"
    for idx in range(2, 6):
        rec = await ledger.append(
            WormAuditAppendRequest(
                event_type="external_review_note",
                transfer_ref=f"tx-{idx}",
                occurred_at=1000 + idx,
                metadata={"note_id": idx},
            )
        )
        assert rec["entry_origin"] == "caller"

    entries = await ledger.list_entries(after_sequence=0, limit=10)
    assert len(entries) == 5
    assert entries[0]["entry_origin"] == "system"
    assert entries[1]["entry_origin"] == "caller"
    assert entries[1]["metadata"]["delegated_by"] == "admin-1"

    # Invalid page_size rejected
    with pytest.raises(ValueError, match="page_size"):
        await ledger.verify_chain(page_size=0)

    # Multi-page verify (page_size=2 across 5 entries = 3 pages) succeeds
    ok = await ledger.verify_chain(page_size=2)
    assert ok["valid"] is True and ok["entry_count"] == 5 and ok["head_hash"] == entries[-1]["entry_hash"]

    # Export includes entry_origin in JSON & CSV and verifies cleanly
    signer = Ed25519PrivateKey.from_private_bytes(bytes([51]) * 32)
    pack = await SupervisorExportService(db, ciph, principal).export_pack(signer, exported_at=2000)
    assert pack["entries"][0]["entry_origin"] == "system"
    assert pack["entries"][1]["entry_origin"] == "caller"
    assert "entry_origin" in pack["csv"].splitlines()[0]
    assert verify_supervisor_pack(pack, signer.public_key()) == {"valid": True, "reasons": []}

    # Tampered pack claiming caller origin with reserved system event_type is rejected
    spoofed = {
        **pack,
        "entries": [
            {**pack["entries"][0], "entry_origin": "caller"},
            *pack["entries"][1:],
        ],
    }
    res_spoof = verify_supervisor_pack(spoofed, signer.public_key())
    assert res_spoof["valid"] is False and "spoofed_system_event_type" in res_spoof["reasons"]

    # Tampering on entry 5 (beyond page 1 when page_size=2) is detected!
    orig_last = dict(db.rows[-1])
    db.rows[-1] = {**orig_last, "entry_hash": "f" * 64}
    broken_tail = await ledger.verify_chain(page_size=2)
    assert broken_tail["valid"] is False and broken_tail["first_broken_sequence"] == 5
    db.rows[-1] = orig_last

    # Truncation/missing rows after head capture triggers incomplete-chain failure
    saved_rows = list(db.rows)

    class _DisappearingRowsDB(_FakeWormDB):
        def __init__(self, rows):
            super().__init__()
            self.rows = rows

        @asynccontextmanager
        async def connection(self):
            async with super().connection() as conn:
                orig_cursor = conn.cursor

                def _wrapped_cursor(**kwargs):
                    cur = orig_cursor(**kwargs)
                    orig_exec = cur.execute

                    async def _exec(sql, params=()):
                        await orig_exec(sql, params)
                        if "WHERE tenant_id = %s AND sequence > %s" in sql and params[1] >= 2:
                            cur._result = []

                    cur.execute = _exec
                    return cur

                conn.cursor = _wrapped_cursor
                yield conn

    trunc_ledger = WormAuditLedger(_DisappearingRowsDB(saved_rows), ciph, principal)
    broken_trunc = await trunc_ledger.verify_chain(page_size=2)
    assert broken_trunc["valid"] is False and broken_trunc["first_broken_sequence"] == 3
    assert record_digest("clearproof/test/v1", {"ok": True})
