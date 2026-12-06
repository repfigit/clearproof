# SPDX-License-Identifier: Apache-2.0
"""Unit tests for unified RootTrustStore quorum activation, post-publication conflict halt, and clear-halt route."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.api.middleware.principal import TenantPrincipalDependency
from src.api.routes import roots_quorum as quorum_route
from src.auth.principal import Principal
from src.protocol.root_quorum import (
    QuorumAttestedRoot,
    QuorumDisagreementError,
    QuorumError,
    RootQuorumPolicy,
    reconcile_quorum_candidates,
    sign_operator_attestation,
)
from src.protocol.root_snapshot import RootAuthority, RootSnapshot, RootTrustError, RootTrustStore, root_key_id
from src.prover.pilot_roots import CurrentRootPins, verify_pilot_roots
from src.services import proof_inspection as pi
from src.services.quorum_roots import (
    QUORUM_HALT_KIND,
    QUORUM_HEAD_KIND,
    QuorumPublishRequest,
    QuorumRootService,
    quorum_halt_record_id,
    quorum_head_record_id,
)
from src.storage.keyring import KeyRing, KeyVersion
from src.storage.pilot_cipher import RecordCipher
from tests.unit.test_pilot_current import current_case as current_case  # noqa: F401
from tests.unit.test_sprint2_bilateral_quorum_rescreen import _FakePilotStore


def _cipher() -> RecordCipher:
    return RecordCipher(KeyRing(KeyVersion("v1", b"k" * 32, 0)))


def _make_quorum_policy(
    tenant_id: str,
    kind: str,
    *,
    chain_id: int,
    registry_address: str,
    not_before: int,
    not_after: int,
    issuer_dids: tuple[str, ...] = (),
) -> tuple[RootQuorumPolicy, list[Ed25519PrivateKey]]:
    keys = [Ed25519PrivateKey.generate() for _ in range(3)]
    authorities = tuple(
        RootAuthority(
            public_key=k.public_key().public_bytes_raw().hex(),
            tenant_id=tenant_id,
            chain_id=chain_id,
            registry_address=registry_address,
            kinds=(kind,),
            issuer_dids=issuer_dids,
            not_before=not_before,
            not_after=not_after,
        )
        for k in keys
    )
    policy = RootQuorumPolicy(
        tenant_id=tenant_id,
        chain_id=chain_id,
        registry_address=registry_address,
        kind=kind,
        threshold=2,
        max_staleness_seconds=3600,
        authorities=authorities,
    )
    return policy, keys


def _quorum_bundle(snapshot: RootSnapshot, keys: list[Ed25519PrivateKey]) -> QuorumAttestedRoot:
    return QuorumAttestedRoot(
        snapshot=snapshot,
        attestations=(
            sign_operator_attestation(snapshot, keys[0], signed_at=snapshot.issued_at),
            sign_operator_attestation(snapshot, keys[1], signed_at=snapshot.issued_at),
        ),
    )


def test_root_trust_store_registers_and_validates_quorum_policies():
    policy, _ = _make_quorum_policy(
        "vasp-a",
        "sanctions-root",
        chain_id=11155111,
        registry_address="0x" + "1" * 40,
        not_before=100,
        not_after=5000,
    )
    store = RootTrustStore([], quorum_policies=[policy])
    assert (
        store.quorum_policy_for(
            tenant_id="vasp-a",
            chain_id=11155111,
            registry_address="0x" + "1" * 40,
            kind="sanctions-root",
        )
        == policy
    )
    assert (
        store.quorum_policy_for(
            tenant_id="vasp-a",
            chain_id=11155111,
            registry_address="0x" + "1" * 40,
            kind="issuer-root",
        )
        is None
    )

    with pytest.raises(ValueError, match="1–256"):
        RootTrustStore([], quorum_policies=[])
    with pytest.raises(ValueError, match="Duplicate"):
        RootTrustStore([], quorum_policies=[policy, policy])


def test_verify_pilot_roots_accepts_and_validates_quorum_attested_head(current_case):
    case = current_case
    ctx = case["context"]
    pins: CurrentRootPins = case["root_pins"]
    base_sanctions: RootSnapshot = case["sanctions"].snapshot
    q_policy, q_keys = _make_quorum_policy(
        pins.tenant_id,
        "sanctions-root",
        chain_id=pins.chain_id,
        registry_address=pins.registry_address,
        not_before=base_sanctions.issued_at - 10,
        not_after=base_sanctions.expires_at + 100,
    )
    q_snap = base_sanctions.model_copy(update={"key_id": root_key_id(q_keys[0].public_key().public_bytes_raw())})
    q_bundle = _quorum_bundle(q_snap, q_keys)

    updated_pins = CurrentRootPins.model_validate({**pins.model_dump(), "sanctions_digest": q_snap.digest})
    updated_ctx = type(ctx).model_validate({**ctx.model_dump(), "sanctions_snapshot_digest": q_snap.digest})
    unified_trust = RootTrustStore(list(case["root_trust"]._authorities), quorum_policies=[q_policy])

    verified = verify_pilot_roots(
        trust=unified_trust,
        pins=updated_pins,
        context=updated_ctx,
        issuance=case["issuance"],
        issuers=case["issuers"],
        sanctions=q_bundle,
        now=case["now"],
    )
    assert verified.sanctions == q_snap

    # Missing quorum policy in RootTrustStore fails closed
    with pytest.raises(RootTrustError, match="Missing root quorum policy"):
        verify_pilot_roots(
            trust=case["root_trust"],
            pins=updated_pins,
            context=updated_ctx,
            issuance=case["issuance"],
            issuers=case["issuers"],
            sanctions=q_bundle,
            now=case["now"],
        )

    # Pin digest mismatch fails closed even with valid quorum bundle
    wrong_bundle = _quorum_bundle(q_snap.model_copy(update={"root": "999999"}), q_keys)
    with pytest.raises(RootTrustError, match="trusted current context"):
        verify_pilot_roots(
            trust=unified_trust,
            pins=updated_pins,
            context=updated_ctx,
            issuance=case["issuance"],
            issuers=case["issuers"],
            sanctions=wrong_bundle,
            now=case["now"],
        )


def test_reconcile_quorum_candidates_rejects_mixed_revision_without_halting():
    policy, keys = _make_quorum_policy(
        "vasp-a",
        "sanctions-root",
        chain_id=11155111,
        registry_address="0x" + "1" * 40,
        not_before=500,
        not_after=5000,
    )
    snap1 = RootSnapshot(
        tenant_id="vasp-a",
        chain_id=11155111,
        registry_address="0x" + "1" * 40,
        kind="sanctions-root",
        revision=1,
        root="111",
        tree_depth=20,
        source_digest="a" * 64,
        issued_at=1000,
        expires_at=2000,
        key_id=policy.authorities[0].key_id,
    )
    snap2 = snap1.model_copy(update={"revision": 2, "previous_digest": snap1.digest, "root": "222"})
    b1 = _quorum_bundle(snap1, keys)
    b2 = _quorum_bundle(snap2, keys)
    with pytest.raises(QuorumError, match="single root scope and revision") as exc_info:
        reconcile_quorum_candidates([b1, b2], policy, now=1010)
    assert not isinstance(exc_info.value, QuorumDisagreementError)


@pytest.mark.asyncio
async def test_post_publication_same_revision_conflict_halts_durably():
    policy, keys = _make_quorum_policy(
        "vasp-a",
        "sanctions-root",
        chain_id=11155111,
        registry_address="0x" + "1" * 40,
        not_before=500,
        not_after=5000,
    )
    principal = Principal(tenant_id="vasp-a", actor_id="admin-1", roles=("tenant:admin", "evidence:decrypt"))
    svc = QuorumRootService(MagicMock(), _cipher(), principal, policy)
    fake_store = _FakePilotStore(principal)
    svc._store = fake_store

    snap1 = RootSnapshot(
        tenant_id="vasp-a",
        chain_id=11155111,
        registry_address="0x" + "1" * 40,
        kind="sanctions-root",
        revision=1,
        root="111",
        tree_depth=20,
        source_digest="a" * 64,
        issued_at=1000,
        expires_at=2000,
        key_id=policy.authorities[0].key_id,
    )
    snap1_conflict = snap1.model_copy(update={"root": "222"})
    b1 = _quorum_bundle(snap1, keys)
    b1_conflict = _quorum_bundle(snap1_conflict, [keys[1], keys[2]])

    pub = await svc.publish(QuorumPublishRequest(candidates=(b1,), idempotency_key="pub-1"), now=1010)
    assert pub["status"] == "published"

    with pytest.raises(QuorumDisagreementError, match="published revision") as exc:
        await svc.publish(QuorumPublishRequest(candidates=(b1_conflict,), idempotency_key="pub-conflict"), now=1015)
    assert exc.value.conflicting_roots == ("111", "222")
    assert fake_store.worm[-1]["event_type"] == "root_quorum_disagreement_halt"

    halt_id = quorum_halt_record_id("sanctions-root", 11155111, "0x" + "1" * 40)
    assert fake_store.records[(QUORUM_HALT_KIND, halt_id)][1]["halted"] is True


@pytest.mark.asyncio
async def test_proof_inspection_loads_quorum_attested_root_and_enforces_halt_and_match(current_case):
    case = current_case
    base_sanctions: RootSnapshot = case["sanctions"].snapshot
    q_policy, q_keys = _make_quorum_policy(
        base_sanctions.tenant_id,
        "sanctions-root",
        chain_id=base_sanctions.chain_id,
        registry_address=base_sanctions.registry_address,
        not_before=base_sanctions.issued_at - 10,
        not_after=base_sanctions.expires_at + 100,
    )
    q_snap = base_sanctions.model_copy(update={"key_id": root_key_id(q_keys[0].public_key().public_bytes_raw())})
    q_bundle = _quorum_bundle(q_snap, q_keys)

    svc = object.__new__(pi.ProofInspectionService)
    svc._principal = Principal(
        tenant_id=base_sanctions.tenant_id,
        actor_id="op-1",
        roles=("proof:inspect", "evidence:decrypt"),
    )
    svc._context = case["context"]
    svc._pins = case["root_pins"]
    policy_stub = SimpleNamespace(digest="p" * 64)
    svc._inputs = {
        "policy_trust": SimpleNamespace(for_transfer=lambda *_a, **_kw: policy_stub),
        "transfer": case["transfer"],
        "issuance": case["issuance"],
        "issuers": case["issuers"],
        "sanctions": q_bundle,
    }

    from src.protocol.root_snapshot import root_scope_id

    head_id = quorum_head_record_id(q_snap)
    halt_id = quorum_halt_record_id(q_snap.kind, q_snap.chain_id, q_snap.registry_address)
    records = {
        ("issuance-root", root_scope_id(case["issuance"].snapshot)): (
            case["issuance"].snapshot.revision,
            case["issuance"].model_dump(mode="json"),
        ),
        ("issuer-root", root_scope_id(case["issuers"].snapshot)): (
            case["issuers"].snapshot.revision,
            case["issuers"].model_dump(mode="json"),
        ),
        (QUORUM_HEAD_KIND, head_id): (q_snap.revision, q_bundle.model_dump(mode="json")),
    }

    async def fake_read(kind, record_id):
        item = records.get((kind, record_id))
        return None if item is None else SimpleNamespace(revision=item[0], value=item[1])

    fake_tx = MagicMock(read=AsyncMock(side_effect=fake_read))

    with (
        patch.object(pi, "load_active_policy", AsyncMock(return_value=policy_stub)),
        patch.object(pi, "activation_scope", return_value="scope"),
        patch.object(pi, "load_unrevoked_enrollment", AsyncMock(return_value="cred-ok")),
    ):
        # 1. Retained quorum head matches -> succeeds!
        assert await svc._load_current_credential(fake_tx, "cred-1", now=case["now"]) == "cred-ok"

        # 2. Mismatched retained quorum head -> fails closed
        records[(QUORUM_HEAD_KIND, head_id)] = (q_snap.revision + 1, q_bundle.model_dump(mode="json"))
        with pytest.raises(RootTrustError, match="differs"):
            await svc._load_current_credential(fake_tx, "cred-1", now=case["now"])

        # 3. Missing retained quorum head -> fails closed
        del records[(QUORUM_HEAD_KIND, head_id)]
        with pytest.raises(RootTrustError, match="not retained"):
            await svc._load_current_credential(fake_tx, "cred-1", now=case["now"])

        # 4. Halted quorum -> fails closed before head lookup
        records[(QUORUM_HALT_KIND, halt_id)] = (1, {"halted": True})
        with pytest.raises(RootTrustError, match="halted"):
            await svc._load_current_credential(fake_tx, "cred-1", now=case["now"])


def test_quorum_clear_halt_route_and_status_scope_filtering():
    policy, keys = _make_quorum_policy(
        "vasp-a",
        "sanctions-root",
        chain_id=11155111,
        registry_address="0x" + "1" * 40,
        not_before=500,
        not_after=5000,
    )
    principal = Principal(
        tenant_id="vasp-a",
        actor_id="admin-1",
        roles=("tenant:admin", "evidence:read", "evidence:decrypt"),
    )

    app = FastAPI()
    app.state.root_quorum_policies = {("vasp-a", "sanctions-root"): policy}
    app.state.db = SimpleNamespace(is_ready=True)
    app.state.record_cipher = _cipher()
    app.dependency_overrides[TenantPrincipalDependency] = lambda: principal
    app.dependency_overrides[quorum_route.pilot_quorum_limiter] = lambda: None
    app.include_router(quorum_route.router)

    client = TestClient(app)
    body = {"kind": "sanctions-root", "reason": "operator_audit_complete"}
    with patch.object(quorum_route, "quorum_time", return_value=1050):
        with patch.object(
            QuorumRootService,
            "clear_halt",
            new=AsyncMock(return_value={"status": "cleared", "kind": "sanctions-root", "cleared_at": 1050}),
        ):
            r = client.post("/pilot/roots/quorum-clear-halt", json=body)
            assert r.status_code == 200 and r.json()["status"] == "cleared"

        assert client.post("/pilot/roots/quorum-clear-halt?x=1", json=body).status_code == 422
        assert client.post("/pilot/roots/quorum-clear-halt", content=b"{bad").status_code == 422

        # Status filters out heads from a different chain/registry even with the same kind
        snap_match = RootSnapshot(
            tenant_id="vasp-a",
            chain_id=11155111,
            registry_address="0x" + "1" * 40,
            kind="sanctions-root",
            revision=1,
            root="111",
            tree_depth=20,
            source_digest="a" * 64,
            issued_at=1000,
            expires_at=2000,
            key_id=policy.authorities[0].key_id,
        )
        snap_other_chain = snap_match.model_copy(update={"chain_id": 1, "root": "999"})
        fake_store = _FakePilotStore(
            principal,
            initial={
                (QUORUM_HEAD_KIND, quorum_head_record_id(snap_match)): (
                    1,
                    _quorum_bundle(snap_match, keys).model_dump(mode="json"),
                ),
                (QUORUM_HEAD_KIND, quorum_head_record_id(snap_other_chain)): (
                    1,
                    _quorum_bundle(snap_other_chain, keys).model_dump(mode="json"),
                ),
            },
        )
        with patch.object(quorum_route, "PilotStore", return_value=fake_store):
            st = client.get("/pilot/roots/quorum-status")
            assert st.status_code == 200
            heads = st.json()["policies"][0]["heads"]
            assert len(heads) == 1 and heads[0]["root"] == "111"

    with patch.object(quorum_route, "require_record_cipher", side_effect=RuntimeError("no key")):
        assert client.post("/pilot/roots/quorum-clear-halt", json=body).status_code == 503
    app.state.db = None
    assert client.post("/pilot/roots/quorum-clear-halt", json=body).status_code == 503
    app.state.root_quorum_policies = {}
    assert client.post("/pilot/roots/quorum-clear-halt", json=body).status_code == 404
    app.state.root_quorum_policies = None
    assert client.post("/pilot/roots/quorum-clear-halt", json=body).status_code == 503
