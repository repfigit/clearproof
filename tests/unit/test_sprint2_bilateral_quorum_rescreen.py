"""Unit tests for Sprint 2:
- Dynamic multi-transfer bilateral transport & receiver (digest map, sync/async resolver, replay guard)
- Peer probe endpoint (POST /pilot/bilateral/probe)
- Unified multi-protocol adapter (TRP-v3, TRISA gRPC SecureEnvelope, TAIP-10 Ed25519 VP)
- Enforced N-of-M root quorum service + route (POST /pilot/roots/quorum-publish) + disagreement halt
- Continuous sanctions delta re-screening service + route (POST /pilot/sanctions/rescreen)
- Declarative PILOT_ROOT_QUORUM_POLICIES loader & lifespan wiring.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from eth_account import Account
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.api.config import EventConfig
from src.api.main import create_app
from src.api.middleware.principal import TenantPrincipalDependency
from src.api.routes import bilateral as bilateral_route
from src.api.routes import roots_quorum as quorum_route
from src.api.routes import sanctions_rescreen as rescreen_route
from src.api.runtime_bootstrap import load_root_quorum_policies
from src.auth.principal import Principal
from src.protocol.bridges.trp_pilot import BilateralProtocolError
from src.protocol.credential import PilotCredential
from src.protocol.discovery import DiscoveryClient, DiscoveryError
from src.protocol.enrollment import EnrollmentConsent
from src.protocol.root_quorum import (
    QuorumAttestedRoot,
    QuorumDisagreementError,
    QuorumError,
    RootQuorumPolicy,
    sign_operator_attestation,
)
from src.protocol.root_snapshot import RootAuthority, RootSnapshot
from src.services.bilateral_transport import (
    BilateralReceiverConfig,
    BilateralReceiverService,
    BilateralSenderConfig,
    BilateralSendRequest,
    BilateralTransportError,
    BilateralTransportService,
)
from src.services.interop_bridge import UnifiedBilateralAdapter
from src.services.quorum_roots import QuorumPublishRequest, QuorumRootService
from src.services.sanctions_rescreening import SanctionsRescreeningService, SanctionsRescreenRequest
from src.services.transfer_session import StoredTransferSession
from src.storage.keyring import KeyRing, KeyVersion
from src.storage.pilot import RecordConflict, RecordSnapshot
from src.storage.pilot_cipher import RecordCipher
from tests.unit.test_bilateral_interop import _make_bilateral_bundle as _bilateral_bundle
from tests.unit.test_bilateral_interop import _make_fake_events


def _cipher() -> RecordCipher:
    return RecordCipher(KeyRing(KeyVersion("v1", b"c" * 32, 0)))


def _make_quorum_policy_and_keys(
    tenant: str = "vasp-a",
    kind: str = "sanctions-root",
    threshold: int = 2,
    issuer_dids: tuple[str, ...] = (),
):
    keys = [Ed25519PrivateKey.from_private_bytes(bytes([10 + i]) * 32) for i in range(3)]
    auths = tuple(
        RootAuthority(
            tenant_id=tenant,
            chain_id=11155111,
            registry_address="0x" + "1" * 40,
            kinds=(kind,),
            issuer_dids=issuer_dids,
            public_key=k.public_key().public_bytes_raw().hex(),
            not_before=1,
            not_after=9999999999,
        )
        for k in keys
    )
    policy = RootQuorumPolicy(
        tenant_id=tenant,
        chain_id=11155111,
        registry_address="0x" + "1" * 40,
        kind=kind,
        threshold=threshold,
        max_staleness_seconds=3600,
        authorities=auths,
    )
    return policy, keys


def _make_snapshot(
    *,
    tenant: str = "vasp-a",
    kind: str = "sanctions-root",
    revision: int = 1,
    root: str = "12345",
    previous_digest: str | None = None,
    issued_at: int = 1000,
    expires_at: int = 2000,
    issuer_did: str | None = None,
    key_id: str = "f" * 64,
) -> RootSnapshot:
    return RootSnapshot(
        tenant_id=tenant,
        chain_id=11155111,
        registry_address="0x" + "1" * 40,
        kind=kind,
        revision=revision,
        root=root,
        previous_digest=previous_digest,
        tree_depth=20,
        source_digest="a" * 64,
        issued_at=issued_at,
        expires_at=expires_at,
        issuer_did=issuer_did,
        key_id=key_id,
    )


class _InMemoryPilotTx:
    """In-memory PilotTransaction double enforcing PilotStore kind/id/mutability invariants."""

    def __init__(self, store: dict, worm: list[dict], principal: Principal):
        self.store = store
        self.worm = worm
        self.principal = principal
        self.tenant_id = principal.tenant_id

    async def read(self, kind: str, record_id: str, *, revision: int | None = None):
        from src.storage.pilot import _identifier, _kind

        _kind(kind)
        _identifier(record_id)
        item = self.store.get((kind, record_id))
        if item is None:
            return None
        return RecordSnapshot(item[0], item[1])

    async def get(self, kind: str, record_id: str):
        snap = await self.read(kind, record_id)
        return snap.value if snap else None

    async def put(self, kind: str, record_id: str, value: dict, *, expected_revision: int | None = None):
        from src.storage.pilot import _identifier, _kind
        from src.storage.pilot_kinds import MUTABLE_PILOT_RECORD_KINDS

        _kind(kind)
        _identifier(record_id)
        cur = self.store.get((kind, record_id))
        if (cur is None and expected_revision is not None) or (cur is not None and cur[0] != expected_revision):
            raise RecordConflict("Record already exists or expected revision differs")
        if cur is not None and kind not in MUTABLE_PILOT_RECORD_KINDS:
            raise RecordConflict("Pilot record is immutable")
        rev = (cur[0] if cur else 0) + 1
        self.store[(kind, record_id)] = (rev, value)
        return rev

    async def record_ids(self, kind: str, *, after: str | None = None, limit: int = 256):
        from src.storage.pilot import _identifier, _kind

        _kind(kind)
        if after is not None:
            _identifier(after)
        ids = sorted(rid for (k, rid) in self.store if k == kind and (after is None or rid > after))
        return ids[:limit]

    async def append_worm_audit(self, *, event_type: str, transfer_ref: str, occurred_at: int, metadata=None):
        entry = {
            "event_type": event_type,
            "transfer_ref": transfer_ref,
            "occurred_at": occurred_at,
            "metadata": metadata or {},
        }
        self.worm.append(entry)
        return entry


class _FakePilotStore:
    def __init__(self, principal: Principal, initial: dict | None = None):
        self.principal = principal
        self.records: dict = dict(initial or {})
        self.worm: list[dict] = []
        self.idem: dict[str, dict] = {}

    def transaction(self):
        store = self

        class _Ctx:
            async def __aenter__(self_inner):
                return _InMemoryPilotTx(store.records, store.worm, store.principal)

            async def __aexit__(self_inner, *args):
                return False

        return _Ctx()

    async def run_idempotent(self, op: str, key: str, req: dict, cb):
        if key in self.idem:
            return self.idem[key]
        async with self.transaction() as tx:
            res = await cb(tx)
        self.idem[key] = res
        return res


# ---------------------------------------------------------------------------
# 1. Dynamic Multi-Transfer Bilateral Transport, Receiver & Probe
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_dynamic_bilateral_multi_transfer_replay_and_probe():
    b = _bilateral_bundle()
    now = b["now"]

    # Dynamic receiver using transfers_by_digest (no static transfer/context!)
    b_events = _make_fake_events(
        Principal(tenant_id=b["transfer"].tenant_id, actor_id="b-recv", roles=("events:ingest", "evidence:decrypt")),
        {},
    )
    recv_cfg = BilateralReceiverConfig(
        recipient_did=b["recipient_did"],
        signing_key=b["recipient_sign_key"],
        peer_trust=b["receiver_trust"],
        decision_trust=b["decision_trust"],
        information_trust=b["information_trust"],
        recipient_trust=b["recipient_trust"],
        private_keys={b["recipient_key_id"]: b["recipient_hpke_priv"]},
        source_id="bilat-in",
        transfers_by_digest={b["transfer"].digest: (b["transfer"], b["context"])},
        events=b_events,
        seen_request_ids=set(),
    )
    app_b = FastAPI()
    app_b.state.bilateral_receivers = {b["recipient_did"]: recv_cfg}
    app_b.dependency_overrides[bilateral_route.pilot_bilateral_receive_limiter] = lambda: None
    app_b.include_router(bilateral_route.router)

    # Dynamic sender with scope=None (derives TransferScope dynamically from retained record!)
    a_principal = Principal(
        tenant_id=b["transfer"].tenant_id, actor_id="a-send", roles=("events:ingest", "evidence:decrypt")
    )
    full_record = {
        **b["record"],
        "transfer": b["transfer"].model_dump(mode="json"),
        "context": b["context"].model_dump(mode="json"),
    }
    a_records = {
        ("receipt", b["receipt_id"]): {k: v for k, v in b["receipt"].items() if k != "receipt_id"},
        ("proof", b["receipt"]["proof_id"]): full_record,
    }
    a_events = _make_fake_events(a_principal, a_records)
    discovery = MagicMock(spec=DiscoveryClient)
    discovery.resolve_hpke_public_key = AsyncMock(return_value=b["recipient_hpke_pub"])

    sender_cfg = BilateralSenderConfig(
        sender_did=b["sender_did"],
        signing_key=b["sender_key"],
        peer_trust=b["sender_trust"],
        source_id="bilat-out",
        scope=None,
        discovery_client=discovery,
        http_transport=httpx.ASGITransport(app=app_b),
    )
    svc = BilateralTransportService(a_events, sender_cfg)

    # Probe peer (with discovery & without discovery + errors)
    probed = await svc.probe_peer(b["recipient_did"], now=now)
    assert probed["reachable"] is True and probed["discovery_checked"] is True and probed["hpke_key_id"]
    with pytest.raises(ValueError, match="clock"):
        await svc.probe_peer(b["recipient_did"], now=-1)

    discovery.resolve_hpke_public_key = AsyncMock(side_effect=DiscoveryError("offline"))
    with pytest.raises(BilateralTransportError):
        await svc.probe_peer(b["recipient_did"], now=now)

    sender_no_disc = BilateralSenderConfig(
        sender_did=b["sender_did"],
        signing_key=b["sender_key"],
        peer_trust=b["sender_trust"],
        source_id="bilat-out",
        scope=None,
        http_transport=httpx.ASGITransport(app=app_b),
    )
    probed2 = await BilateralTransportService(a_events, sender_no_disc).probe_peer(b["recipient_did"], now=now)
    assert probed2["discovery_checked"] is False and probed2["hpke_key_id"] is None

    # Dynamic send succeeds without hardcoded scope
    with patch.object(bilateral_route, "bilateral_time", return_value=now):
        res = await BilateralTransportService(a_events, sender_no_disc).send(
            BilateralSendRequest(
                receipt_id=b["receipt_id"], delivery_id="dyn-1", source_sequence=1, recipient_did=b["recipient_did"]
            ),
            now=now,
        )
        assert res["outcome"] == "accepted"

        # Replaying the exact same request_id is rejected by receiver replay guard (422 -> 502 on sender)
        with pytest.raises(BilateralTransportError, match="422"):
            await BilateralTransportService(a_events, sender_no_disc).send(
                BilateralSendRequest(
                    receipt_id=b["receipt_id"], delivery_id="dyn-2", source_sequence=2, recipient_did=b["recipient_did"]
                ),
                now=now,
            )

    # Dynamic scope failure branches (missing transfer/context; tenant mismatch)
    bad_records_1 = {
        ("receipt", b["receipt_id"]): {k: v for k, v in b["receipt"].items() if k != "receipt_id"},
        ("proof", b["receipt"]["proof_id"]): {k: v for k, v in b["record"].items() if k != "transfer"},
    }
    with pytest.raises(BilateralProtocolError, match="lacks transfer/context"):
        BilateralTransportService(_make_fake_events(a_principal, bad_records_1), sender_no_disc)._resolve_scope(
            bad_records_1[("proof", b["receipt"]["proof_id"])]
        )
    other_principal = Principal(tenant_id="other-tenant", actor_id="a", roles=("events:ingest", "evidence:decrypt"))
    with pytest.raises(BilateralProtocolError, match="tenant differs"):
        BilateralTransportService(_make_fake_events(other_principal, a_records), sender_no_disc)._resolve_scope(
            full_record
        )

    # Dynamic receiver resolver branches: sync callable, async callable, unknown digest, unconfigured
    adapter = UnifiedBilateralAdapter()
    signed_req = adapter.build_signed_request(
        b["record"],
        b["receipt"],
        sender_did=b["sender_did"],
        recipient_did=b["recipient_did"],
        sent_at=now,
        signing_key=b["sender_key"],
    )

    sync_recv = BilateralReceiverService(
        BilateralReceiverConfig(
            recipient_did=b["recipient_did"],
            signing_key=b["recipient_sign_key"],
            peer_trust=b["receiver_trust"],
            decision_trust=b["decision_trust"],
            information_trust=b["information_trust"],
            recipient_trust=b["recipient_trust"],
            private_keys={b["recipient_key_id"]: b["recipient_hpke_priv"]},
            source_id="s",
            transfer_resolver=lambda req: (b["transfer"], b["context"]),
        )
    )
    assert (await sync_recv.receive(signed_req, now=now)).outcome == "accepted"

    async def _async_res(req):
        return b["transfer"], b["context"]

    async_recv = BilateralReceiverService(
        BilateralReceiverConfig(
            recipient_did=b["recipient_did"],
            signing_key=b["recipient_sign_key"],
            peer_trust=b["receiver_trust"],
            decision_trust=b["decision_trust"],
            information_trust=b["information_trust"],
            recipient_trust=b["recipient_trust"],
            private_keys={b["recipient_key_id"]: b["recipient_hpke_priv"]},
            source_id="s",
            transfer_resolver=_async_res,
        )
    )
    assert (await async_recv.receive(signed_req, now=now)).outcome == "accepted"

    empty_map_recv = BilateralReceiverService(
        BilateralReceiverConfig(
            recipient_did=b["recipient_did"],
            signing_key=b["recipient_sign_key"],
            peer_trust=b["receiver_trust"],
            decision_trust=b["decision_trust"],
            information_trust=b["information_trust"],
            recipient_trust=b["recipient_trust"],
            private_keys={b["recipient_key_id"]: b["recipient_hpke_priv"]},
            source_id="s",
            transfers_by_digest={},
        )
    )
    with pytest.raises(BilateralProtocolError, match="No matching beneficiary"):
        await empty_map_recv.receive(signed_req, now=now)

    unconfigured_recv = BilateralReceiverService(
        BilateralReceiverConfig(
            recipient_did=b["recipient_did"],
            signing_key=b["recipient_sign_key"],
            peer_trust=b["receiver_trust"],
            decision_trust=b["decision_trust"],
            information_trust=b["information_trust"],
            recipient_trust=b["recipient_trust"],
            private_keys={b["recipient_key_id"]: b["recipient_hpke_priv"]},
            source_id="s",
        )
    )
    with pytest.raises(BilateralProtocolError, match="lacks transfer/context"):
        await unconfigured_recv.receive(signed_req, now=now)


def test_bilateral_probe_route():
    b = _bilateral_bundle()
    principal = Principal(
        tenant_id=b["transfer"].tenant_id, actor_id="probe-1", roles=("events:ingest", "evidence:decrypt")
    )
    sender_cfg = BilateralSenderConfig(
        sender_did=b["sender_did"],
        signing_key=b["sender_key"],
        peer_trust=b["sender_trust"],
        source_id="bilat-out",
    )
    app = FastAPI()
    app.state.bilateral_senders = {principal.tenant_id: sender_cfg}
    app.state.db = SimpleNamespace(is_ready=True)
    app.state.record_cipher = _cipher()
    app.state.event_config = EventConfig(authorities=())
    app.dependency_overrides[TenantPrincipalDependency] = lambda: principal
    app.dependency_overrides[bilateral_route.pilot_bilateral_limiter] = lambda: None
    app.include_router(bilateral_route.router)

    client = TestClient(app)
    with patch.object(bilateral_route, "bilateral_time", return_value=b["now"]):
        r = client.post("/pilot/bilateral/probe", json={"recipient_did": b["recipient_did"]})
        assert r.status_code == 200 and r.json()["reachable"] is True

        assert client.post("/pilot/bilateral/probe?x=1", json={"recipient_did": b["recipient_did"]}).status_code == 422
        assert client.post("/pilot/bilateral/probe", content=b"{bad").status_code == 422
        assert (
            client.post("/pilot/bilateral/probe", json={"recipient_did": "did:web:unknown.example"}).status_code == 422
        )

        with patch.object(BilateralTransportService, "probe_peer", side_effect=BilateralTransportError("down")):
            assert client.post("/pilot/bilateral/probe", json={"recipient_did": b["recipient_did"]}).status_code == 502
        with patch.object(bilateral_route, "BilateralTransportService", side_effect=ValueError("bad")):
            assert client.post("/pilot/bilateral/probe", json={"recipient_did": b["recipient_did"]}).status_code == 503

    app.state.event_config = None
    assert client.post("/pilot/bilateral/probe", json={"recipient_did": b["recipient_did"]}).status_code == 503
    app.state.db = None
    assert client.post("/pilot/bilateral/probe", json={"recipient_did": b["recipient_did"]}).status_code == 503
    app.state.bilateral_senders = None
    assert client.post("/pilot/bilateral/probe", json={"recipient_did": b["recipient_did"]}).status_code == 503


# ---------------------------------------------------------------------------
# 2. Unified Multi-Protocol Interop Adapter (TRP-v3 + TRISA + TAIP-10)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_unified_bilateral_adapter_trisa_and_taip10():
    b = _bilateral_bundle()
    now = b["now"]
    adapter = UnifiedBilateralAdapter()

    # TRISA gRPC SecureEnvelope round-trip into shared BilateralReceiverService
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    envelope = adapter.seal_trisa_envelope(
        b["record"],
        b["receipt"],
        transfer_id=b["transfer"].transfer_id,
        sender_did=b["sender_did"],
        recipient_did=b["recipient_did"],
        sent_at=now,
        signing_key=b["sender_key"],
        beneficiary_public_key=rsa_priv.public_key(),
    )
    receiver = BilateralReceiverService(
        BilateralReceiverConfig(
            recipient_did=b["recipient_did"],
            signing_key=b["recipient_sign_key"],
            peer_trust=b["receiver_trust"],
            decision_trust=b["decision_trust"],
            information_trust=b["information_trust"],
            recipient_trust=b["recipient_trust"],
            private_keys={b["recipient_key_id"]: b["recipient_hpke_priv"]},
            source_id="trisa-in",
            transfers_by_digest={b["transfer"].digest: (b["transfer"], b["context"])},
        )
    )
    resp = await adapter.receive_trisa_envelope(envelope, beneficiary_private_key=rsa_priv, receiver=receiver, now=now)
    assert resp.outcome == "accepted"

    # TAIP-10 Ed25519 Verifiable Presentation round-trip
    vp = adapter.build_taip10_presentation(
        b["record"], b["receipt"], originator_vasp_did=b["sender_did"], signing_key=b["sender_key"]
    )
    assert (
        adapter.verify_taip10_presentation(
            vp,
            public_key=b["sender_key"].public_key(),
            receipt=b["receipt"],
            context=b["context"],
            authorization_request=b["record"],
        )
        is True
    )
    assert (
        adapter.verify_taip10_presentation(
            vp,
            public_key=b["recipient_sign_key"].public_key(),
            receipt=b["receipt"],
            context=b["context"],
            authorization_request=b["record"],
        )
        is False
    )


# ---------------------------------------------------------------------------
# 3. Enforced N-of-M Root Quorum Service & Route
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_quorum_root_service_publish_predecessor_and_disagreement_halt():
    policy, keys = _make_quorum_policy_and_keys("vasp-a", "sanctions-root", threshold=2)
    principal = Principal(tenant_id="vasp-a", actor_id="admin-1", roles=("tenant:admin", "evidence:decrypt"))

    # Wrong tenant policy rejected
    wrong_policy, _ = _make_quorum_policy_and_keys("vasp-b", "sanctions-root", threshold=2)
    with pytest.raises(QuorumError, match="tenant differs"):
        QuorumRootService(MagicMock(), _cipher(), principal, wrong_policy)

    svc = QuorumRootService(MagicMock(), _cipher(), principal, policy)
    fake_store = _FakePilotStore(principal)
    svc._store = fake_store

    # Invalid clock rejected
    snap1 = _make_snapshot(revision=1, root="111")
    b1 = QuorumAttestedRoot(
        snapshot=snap1,
        attestations=(
            sign_operator_attestation(snap1, keys[0], signed_at=1000),
            sign_operator_attestation(snap1, keys[1], signed_at=1000),
        ),
    )
    with pytest.raises(ValueError, match="clock"):
        await svc.publish(QuorumPublishRequest(candidates=(b1,), idempotency_key="q-0"), now=-1)

    # Disagreement halt: two candidates with conflicting roots for rev 1 -> durable halt + WORM audit
    snap1_alt = _make_snapshot(revision=1, root="999")
    b1_alt = QuorumAttestedRoot(
        snapshot=snap1_alt,
        attestations=(
            sign_operator_attestation(snap1_alt, keys[0], signed_at=1000),
            sign_operator_attestation(snap1_alt, keys[2], signed_at=1000),
        ),
    )
    assert (await svc.clear_halt(now=1005))["status"] == "not_halted"
    with pytest.raises(ValueError, match="clock"):
        await svc.clear_halt(now=-1)

    with pytest.raises(QuorumDisagreementError):
        await svc.publish(QuorumPublishRequest(candidates=(b1, b1_alt), idempotency_key="q-halt"), now=1010)
    assert fake_store.worm[-1]["event_type"] == "root_quorum_disagreement_halt"

    # Subsequent publish of a single valid candidate stays blocked until admin clears the durable halt
    with pytest.raises(QuorumDisagreementError, match="halted"):
        await svc.publish(QuorumPublishRequest(candidates=(b1,), idempotency_key="q-while-halted"), now=1010)

    # Admin clears the halt and records a WORM audit event; idempotent not_halted afterward
    cleared = await svc.clear_halt(now=1011, reason="verified_root_111")
    assert cleared == {"status": "cleared", "kind": "sanctions-root", "cleared_at": 1011}
    assert fake_store.worm[-1]["event_type"] == "root_quorum_halt_cleared"
    assert (await svc.clear_halt(now=1012))["status"] == "not_halted"

    # Initial revision != 1 rejected
    snap_bad_init = _make_snapshot(revision=2, root="111", previous_digest="b" * 64)
    b_bad_init = QuorumAttestedRoot(
        snapshot=snap_bad_init,
        attestations=(
            sign_operator_attestation(snap_bad_init, keys[0], signed_at=1000),
            sign_operator_attestation(snap_bad_init, keys[1], signed_at=1000),
        ),
    )
    with pytest.raises(RecordConflict, match="must be one"):
        await svc.publish(QuorumPublishRequest(candidates=(b_bad_init,), idempotency_key="q-bad1"), now=1010)

    # Publish revision 1 cleanly into isolated root-quorum storage (never overwrites SignedRootSnapshot slots)
    res1 = await svc.publish(QuorumPublishRequest(candidates=(b1,), idempotency_key="q-1"), now=1010)
    assert res1["status"] == "published" and res1["revision"] == 1
    assert fake_store.worm[-1]["event_type"] == "root_quorum_published"
    assert not any(kind == "sanctions-root" for kind, _ in fake_store.records)
    assert any(kind == "root-quorum" for kind, _ in fake_store.records)
    from src.storage.pilot import _identifier, _kind

    for kind, rid in fake_store.records:
        _kind(kind)
        _identifier(rid)

    # Bad predecessor on rev 2 rejected
    snap2_bad = _make_snapshot(revision=2, root="222", previous_digest="f" * 64, issued_at=1020)
    b2_bad = QuorumAttestedRoot(
        snapshot=snap2_bad,
        attestations=(
            sign_operator_attestation(snap2_bad, keys[0], signed_at=1020),
            sign_operator_attestation(snap2_bad, keys[1], signed_at=1020),
        ),
    )
    with pytest.raises(RecordConflict, match="predecessor"):
        await svc.publish(QuorumPublishRequest(candidates=(b2_bad,), idempotency_key="q-bad2"), now=1030)

    # Valid rev 2 chains cleanly
    snap2 = _make_snapshot(revision=2, root="222", previous_digest=snap1.digest, issued_at=1020)
    b2 = QuorumAttestedRoot(
        snapshot=snap2,
        attestations=(
            sign_operator_attestation(snap2, keys[0], signed_at=1020),
            sign_operator_attestation(snap2, keys[2], signed_at=1020),
        ),
    )
    res2 = await svc.publish(QuorumPublishRequest(candidates=(b2,), idempotency_key="q-2"), now=1030)
    assert res2["revision"] == 2

    # Issuance root enforces require_issuer
    iss_policy, iss_keys = _make_quorum_policy_and_keys(
        "vasp-a", "issuance-root", threshold=2, issuer_dids=("did:web:issuer.example",)
    )
    iss_principal = Principal(
        tenant_id="vasp-a",
        actor_id="admin-1",
        roles=("tenant:admin", "credential:issue", "evidence:decrypt"),
        issuer_dids=("did:web:issuer.example",),
    )
    iss_svc = QuorumRootService(MagicMock(), _cipher(), iss_principal, iss_policy)
    iss_svc._store = _FakePilotStore(iss_principal)
    iss_snap = _make_snapshot(kind="issuance-root", revision=1, root="555", issuer_did="did:web:issuer.example")
    iss_b = QuorumAttestedRoot(
        snapshot=iss_snap,
        attestations=(
            sign_operator_attestation(iss_snap, iss_keys[0], signed_at=1000),
            sign_operator_attestation(iss_snap, iss_keys[1], signed_at=1000),
        ),
    )
    assert (await iss_svc.publish(QuorumPublishRequest(candidates=(iss_b,), idempotency_key="qi-1"), now=1010))[
        "kind"
    ] == "issuance-root"


@pytest.mark.asyncio
async def test_proof_inspection_rejects_halted_quorum_root():
    from src.protocol.root_snapshot import RootTrustError, SignedRootSnapshot, root_key_id, sign_root
    from src.services import proof_inspection as pi
    from src.services.quorum_roots import QUORUM_HALT_KIND, quorum_halt_record_id

    signer = Ed25519PrivateKey.generate()
    snap = _make_snapshot(revision=1, root="111").model_copy(
        update={"key_id": root_key_id(signer.public_key().public_bytes_raw())}
    )
    signed = sign_root(snap, signer)
    assert isinstance(signed, SignedRootSnapshot)

    svc = object.__new__(pi.ProofInspectionService)
    svc._principal = Principal(tenant_id="vasp-a", actor_id="op-1", roles=("proof:inspect", "evidence:decrypt"))
    svc._context = SimpleNamespace(evaluated_at=1010)
    svc._pins = SimpleNamespace(chain_id=11155111, registry_address="0x" + "9" * 40)
    policy_stub = SimpleNamespace(digest="p" * 64)
    svc._inputs = {
        "policy_trust": SimpleNamespace(for_transfer=lambda *_args, **_kw: policy_stub),
        "transfer": object(),
        "issuance": signed,
        "issuers": signed,
        "sanctions": signed,
    }

    halt_id = quorum_halt_record_id(snap.kind, snap.chain_id, snap.registry_address)
    fake_tx = MagicMock()

    async def fake_read(kind, record_id):
        if kind == QUORUM_HALT_KIND and record_id == halt_id:
            return SimpleNamespace(revision=1, value={"halted": True})
        return None

    fake_tx.read = AsyncMock(side_effect=fake_read)

    with (
        patch.object(pi, "load_active_policy", AsyncMock(return_value=policy_stub)),
        patch.object(pi, "activation_scope", return_value="scope"),
        patch.object(pi, "load_unrevoked_enrollment", AsyncMock(return_value="cred-ok")),
    ):
        with pytest.raises(RootTrustError, match="halted"):
            await svc._load_current_credential(fake_tx, "cred-1", now=1010)


def test_quorum_root_route_and_loader(monkeypatch):
    policy, keys = _make_quorum_policy_and_keys("vasp-a", "sanctions-root", threshold=2)
    principal = Principal(tenant_id="vasp-a", actor_id="admin-1", roles=("tenant:admin", "evidence:decrypt"))
    snap1 = _make_snapshot(revision=1, root="111")
    b1 = QuorumAttestedRoot(
        snapshot=snap1,
        attestations=(
            sign_operator_attestation(snap1, keys[0], signed_at=1000),
            sign_operator_attestation(snap1, keys[1], signed_at=1000),
        ),
    )
    req_body = QuorumPublishRequest(candidates=(b1,), idempotency_key="rq-1").model_dump(mode="json")

    app = FastAPI()
    app.state.root_quorum_policies = {("vasp-a", "sanctions-root"): policy}
    app.state.db = SimpleNamespace(is_ready=True)
    app.state.record_cipher = _cipher()
    app.dependency_overrides[TenantPrincipalDependency] = lambda: principal
    app.dependency_overrides[quorum_route.pilot_quorum_limiter] = lambda: None
    app.include_router(quorum_route.router)

    client = TestClient(app)
    with patch.object(quorum_route, "quorum_time", return_value=1010):
        with patch.object(QuorumRootService, "publish", new=AsyncMock(return_value={"status": "published"})):
            assert client.post("/pilot/roots/quorum-publish", json=req_body).status_code == 201
        with patch.object(
            QuorumRootService, "publish", side_effect=QuorumDisagreementError("split", conflicting_roots=("1", "2"))
        ):
            assert client.post("/pilot/roots/quorum-publish", json=req_body).status_code == 409
        with patch.object(QuorumRootService, "publish", side_effect=RecordConflict("dup")):
            assert client.post("/pilot/roots/quorum-publish", json=req_body).status_code == 409
        with patch.object(QuorumRootService, "publish", side_effect=QuorumError("stale")):
            assert client.post("/pilot/roots/quorum-publish", json=req_body).status_code == 422

        assert client.post("/pilot/roots/quorum-publish?q=1", json=req_body).status_code == 422
        assert client.post("/pilot/roots/quorum-publish", content=b"{bad").status_code == 422

    with patch.object(quorum_route, "require_record_cipher", side_effect=RuntimeError("no key")):
        assert client.post("/pilot/roots/quorum-publish", json=req_body).status_code == 503
    app.state.db = None
    assert client.post("/pilot/roots/quorum-publish", json=req_body).status_code == 503
    app.state.root_quorum_policies = {}
    assert client.post("/pilot/roots/quorum-publish", json=req_body).status_code == 404
    app.state.root_quorum_policies = None
    assert client.post("/pilot/roots/quorum-publish", json=req_body).status_code == 503
    assert quorum_route.quorum_time() > 0

    # Declarative loader + lifespan fail-closed
    assert load_root_quorum_policies({}) == {}
    loaded = load_root_quorum_policies(
        {"PILOT_ROOT_QUORUM_POLICIES": json.dumps({"policies": [policy.model_dump(mode="json")]})}
    )
    assert ("vasp-a", "sanctions-root") in loaded
    with pytest.raises(ValueError, match="Duplicate"):
        load_root_quorum_policies(
            {
                "PILOT_ROOT_QUORUM_POLICIES": json.dumps(
                    {"policies": [policy.model_dump(mode="json"), policy.model_dump(mode="json")]}
                )
            }
        )
    monkeypatch.setenv("PII_MASTER_KEY", "a" * 64)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("PILOT_ROOT_QUORUM_POLICIES", "{bad")
    with pytest.raises(RuntimeError, match="root quorum policy"):
        with TestClient(create_app()):
            pass


# ---------------------------------------------------------------------------
# 4. Continuous Sanctions Delta Re-Screening Service & Route
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_sanctions_rescreening_service_and_route():
    b = _bilateral_bundle()
    now = b["now"]
    principal = Principal(
        tenant_id=b["transfer"].tenant_id,
        actor_id="compliance-admin",
        roles=("tenant:admin", "credential:revoke", "evidence:decrypt"),
        issuer_dids=("did:web:issuer.example",),
    )

    hit_acct = Account.from_key(bytes([71]) * 32)
    clean_acct = Account.from_key(bytes([72]) * 32)

    def _cred_record(acct, nonce: str, *, expires_at: int):
        cred = PilotCredential(
            tenant_id=principal.tenant_id,
            issuer_did="did:web:issuer.example",
            subject_wallet=acct.address.lower(),
            holder_commitment="123456789",
            jurisdiction="US",
            kyc_tier=3,
            sanctions_clear=True,
            issued_at=now - 100,
            expires_at=expires_at,
            credential_nonce=nonce,
        )
        consent = EnrollmentConsent(
            credential=cred,
            chain_id=int(b["context"].deployment_chain_id),
            registry_address=b["context"].deployment_address,
            consent_expires_at=min(now + 300, expires_at),
        )
        return {"consent": consent.model_dump(mode="json")}

    cid_hit = "1" * 64
    cid_clean = "2" * 64
    cid_revoked = "3" * 64
    cid_expired = "4" * 64

    # Active session referencing originator wallet + expired session
    sess_active = StoredTransferSession(
        session_id="sess-active",
        profile_id="prof-1",
        profile_revision=1,
        tenant_id=principal.tenant_id,
        transfer=b["transfer"],
        context=b["context"],
        valuation_approval=b["fx"]["valuation_approval"],
    )
    expired_transfer = b["transfer"].model_copy(update={"expires_at": now - 1})
    sess_expired = StoredTransferSession(
        session_id="sess-expired",
        profile_id="prof-1",
        profile_revision=1,
        tenant_id=principal.tenant_id,
        transfer=expired_transfer,
        context=b["context"],
        valuation_approval=b["fx"]["valuation_approval"],
    )

    initial = {
        ("credential", cid_hit): (1, _cred_record(hit_acct, cid_hit, expires_at=now + 1000)),
        ("credential", cid_clean): (1, _cred_record(clean_acct, cid_clean, expires_at=now + 1000)),
        ("credential", cid_revoked): (1, _cred_record(hit_acct, cid_revoked, expires_at=now + 1000)),
        ("revocation", cid_revoked): (1, {"credential_id": cid_revoked}),
        ("credential", cid_expired): (1, _cred_record(hit_acct, cid_expired, expires_at=now - 1)),
        ("transfer-session", "sess-active"): (1, sess_active.model_dump(mode="json")),
        ("transfer-session", "sess-expired"): (1, sess_expired.model_dump(mode="json")),
    }
    svc = SanctionsRescreeningService(MagicMock(), _cipher(), principal)
    fake_store = _FakePilotStore(principal, initial)
    svc._store = fake_store

    # Invalid clock rejected
    with pytest.raises(ValueError, match="clock"):
        await svc.rescreen(
            SanctionsRescreenRequest(sanctions_addresses=(hit_acct.address.lower(),), idempotency_key="rs-0"),
            now=-1,
        )

    # Report-only rescreen (auto_revoke=False)
    rep1 = await svc.rescreen(
        SanctionsRescreenRequest(
            sanctions_addresses=(hit_acct.address.lower(), b["transfer"].originator.wallet),
            sanctions_root="99999",
            auto_revoke=False,
            idempotency_key="rs-1",
        ),
        now=now,
    )
    assert rep1["scanned_credentials"] == 2
    assert rep1["hit_credential_ids"] == [cid_hit]
    assert rep1["revoked_credential_ids"] == []
    assert rep1["scanned_sessions"] == 1
    assert rep1["hit_session_ids"] == ["sess-active"]
    assert rep1["action_required"] is True
    assert fake_store.worm[-1]["event_type"] == "sanctions_rescreen_completed"

    # Auto-revoke rescreen revokes cid_hit
    rep2 = await svc.rescreen(
        SanctionsRescreenRequest(
            sanctions_addresses=(hit_acct.address.lower(),),
            auto_revoke=True,
            idempotency_key="rs-2",
        ),
        now=now,
    )
    assert rep2["revoked_credential_ids"] == [cid_hit]
    assert ("revocation", cid_hit) in fake_store.records

    # Cover pagination & missing-record skip branches in _all_record_ids / rescreen
    class _PagedTx(_InMemoryPilotTx):
        def __init__(self, *args):
            super().__init__(*args)
            self._calls = 0

        async def record_ids(self, kind: str, *, after: str | None = None, limit: int = 256):
            if kind == "credential":
                self._calls += 1
                if self._calls == 1:
                    return [f"missing-{i:03d}" for i in range(256)]
                return []
            return ["missing-session"]

    paged_store = _FakePilotStore(principal)
    paged_tx = _PagedTx({}, [], principal)
    ids = await svc._all_record_ids(paged_tx, "credential")
    assert len(ids) == 256

    class _MissingStore(_FakePilotStore):
        def transaction(self):
            class _Ctx:
                async def __aenter__(self_inner):
                    return _PagedTx({}, paged_store.worm, principal)

                async def __aexit__(self_inner, *args):
                    return False

            return _Ctx()

    svc._store = _MissingStore(principal)
    rep3 = await svc.rescreen(
        SanctionsRescreenRequest(sanctions_addresses=(clean_acct.address.lower(),), idempotency_key="rs-3"),
        now=now,
    )
    assert rep3["scanned_credentials"] == 0 and rep3["scanned_sessions"] == 0

    svc._store = _FakePilotStore(
        principal, {("credential", f"{i:064x}"): initial["credential", cid_hit] for i in range(257)}
    )
    with pytest.raises(rescreen_route.RescreenPageRequired):
        await svc.rescreen(
            SanctionsRescreenRequest(sanctions_addresses=(hit_acct.address.lower(),), idempotency_key="many"),
            now=now,
        )

    # Route tests
    app = FastAPI()
    app.state.db = SimpleNamespace(is_ready=True)
    app.state.record_cipher = _cipher()
    app.dependency_overrides[TenantPrincipalDependency] = lambda: principal
    app.dependency_overrides[rescreen_route.pilot_rescreen_limiter] = lambda: None
    app.include_router(rescreen_route.router)

    client = TestClient(app)
    body = {
        "sanctions_addresses": [hit_acct.address.lower()],
        "idempotency_key": "rr-1",
    }
    with patch.object(SanctionsRescreeningService, "rescreen", side_effect=rescreen_route.RescreenPageRequired):
        assert client.post("/pilot/sanctions/rescreen", json=body).status_code == 422
    with patch.object(rescreen_route, "rescreen_time", return_value=now):
        with patch.object(SanctionsRescreeningService, "rescreen", new=AsyncMock(return_value=rep1)):
            assert client.post("/pilot/sanctions/rescreen", json=body).status_code == 200
        with patch.object(SanctionsRescreeningService, "rescreen", side_effect=RecordConflict("dup")):
            assert client.post("/pilot/sanctions/rescreen", json=body).status_code == 409
        assert client.post("/pilot/sanctions/rescreen?q=1", json=body).status_code == 422
        assert client.post("/pilot/sanctions/rescreen", content=b"{bad").status_code == 422

    with patch.object(rescreen_route, "require_record_cipher", side_effect=RuntimeError("no key")):
        assert client.post("/pilot/sanctions/rescreen", json=body).status_code == 503
    app.state.db = None
    assert client.post("/pilot/sanctions/rescreen", json=body).status_code == 503
    assert rescreen_route.rescreen_time() > 0
