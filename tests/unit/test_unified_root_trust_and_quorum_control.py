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


@pytest.mark.asyncio
async def test_authorization_evidence_and_history_statement_support_quorum_roots(current_case):
    import base64
    import hashlib

    from eth_account import Account

    from src.protocol.canonical import canonical_bytes
    from src.protocol.enrollment import EnrollmentConsent
    from src.protocol.root_quorum import verify_root_quorum
    from src.protocol.root_snapshot import root_scope_id
    from src.prover.history_statement import HistoryStatementTrust, reconstruct_history_statement
    from src.services.authorization_evidence import retain_authorization_evidence
    from src.services.policy_activation import activation_scope
    from src.services.quorum_roots import root_record_locator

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

    # verify_root_quorum review clock validation
    with pytest.raises(QuorumError, match="review clock"):
        verify_root_quorum(q_bundle, q_policy, now=case["now"], verified_at=case["now"] - 1)

    updated_pins = CurrentRootPins.model_validate({**case["root_pins"].model_dump(), "sanctions_digest": q_snap.digest})
    updated_ctx = type(case["context"]).model_validate(
        {**case["context"].model_dump(), "sanctions_snapshot_digest": q_snap.digest}
    )
    unified_trust = RootTrustStore(list(case["root_trust"]._authorities), quorum_policies=[q_policy])

    # Sign an enrollment consent matching case["credential"]
    wallet_acct = Account.from_key(bytes([42]) * 32)
    cred = type(case["credential"]).model_validate(
        {**case["credential"].model_dump(), "subject_wallet": wallet_acct.address.lower()}
    )
    transfer = type(case["transfer"]).model_validate(
        {
            **case["transfer"].model_dump(),
            "originator": {**case["transfer"].originator.model_dump(), "wallet": wallet_acct.address.lower()},
        }
    )
    updated_ctx = type(updated_ctx).model_validate({**updated_ctx.model_dump(), "transfer_digest": transfer.digest})
    consent = EnrollmentConsent(
        credential=cred,
        chain_id=updated_pins.chain_id,
        registry_address=updated_pins.registry_address,
        consent_expires_at=cred.issued_at + 300,
    )
    wallet_sig = wallet_acct.sign_message(consent.signing_message()).signature.hex()
    if not wallet_sig.startswith("0x"):
        wallet_sig = "0x" + wallet_sig
    enrollment_record = {
        "schema_version": "clearproof-enrolled-credential-v1",
        "consent": consent.model_dump(mode="json"),
        "signature": wallet_sig,
        "credential_commitment": cred.commitment,
        "accepted_at": case["now"] - 5,
    }

    policy = case["policy_trust"].for_transfer(transfer, updated_ctx, tenant_id=updated_pins.tenant_id, now=case["now"])
    principal = Principal(
        tenant_id=updated_pins.tenant_id,
        actor_id="op-1",
        roles=("proof:generate", "proof:consume", "evidence:decrypt"),
    )
    inputs = {
        "transfer": transfer,
        "context": updated_ctx,
        "registry": case["registry"],
        "policy_trust": case["policy_trust"],
        "valuation_approval": case["valuation_approval"],
        "valuation_trust": case["valuation_trust"],
        "root_trust": unified_trust,
        "root_pins": updated_pins,
        "issuance": case["issuance"],
        "issuers": case["issuers"],
        "sanctions": q_bundle,
    }

    q_kind, q_id = root_record_locator(q_bundle)
    assert q_kind == QUORUM_HEAD_KIND
    store = _FakePilotStore(
        principal,
        initial={
            ("credential", cred.credential_nonce): (1, enrollment_record),
            ("policy", policy.digest): (1, policy.model_dump(mode="json")),
            ("policy-activation", activation_scope(policy)): (1, {"policy_digest": policy.digest}),
            ("issuance-root", root_scope_id(case["issuance"].snapshot)): (
                case["issuance"].snapshot.revision,
                case["issuance"].model_dump(mode="json"),
            ),
            ("issuer-root", root_scope_id(case["issuers"].snapshot)): (
                case["issuers"].snapshot.revision,
                case["issuers"].model_dump(mode="json"),
            ),
            (q_kind, q_id): (q_snap.revision, q_bundle.model_dump(mode="json")),
        },
    )
    verifier = SimpleNamespace(artifacts=case["artifacts"], bundle=b"SYNTHETIC-RUNTIME")

    async with store.transaction() as tx:
        evidence_id = await retain_authorization_evidence(
            tx,
            inputs=inputs,
            verifier=verifier,
            credential_id=cred.credential_nonce,
            fact_ids=(),
            policy=policy,
            now=case["now"],
        )
    manifest = store.records[("authorization-evidence", evidence_id)][1]
    assert any(ref["kind"] == QUORUM_HEAD_KIND and ref["record_id"] == q_id for ref in manifest["records"])

    # Revision mismatch in retained root slot fails closed
    store.records[(q_kind, q_id)] = (q_snap.revision + 1, q_bundle.model_dump(mode="json"))
    async with store.transaction() as tx:
        with pytest.raises(ValueError, match="revision differs"):
            await retain_authorization_evidence(
                tx,
                inputs=inputs,
                verifier=verifier,
                credential_id=cred.credential_nonce,
                fact_ids=(),
                policy=policy,
                now=case["now"],
            )

    # Historical reconstruction supports quorum-attested root records
    store.records[(q_kind, q_id)] = (q_snap.revision, q_bundle.model_dump(mode="json"))
    bundle = {
        "proof": {
            "credential_id": cred.credential_nonce,
            "transfer": transfer.model_dump(mode="json"),
            "context": updated_ctx.model_dump(mode="json"),
        },
        "receipt": {"authorized_at": case["now"]},
        "records": [
            {
                "kind": ref["kind"],
                "record_id": ref["record_id"],
                "value": store.records[(ref["kind"], ref["record_id"])][1],
            }
            for ref in manifest["records"]
        ],
        "configuration_base64": {
            "asset_registry": base64.b64encode(
                canonical_bytes([a.model_dump(mode="json") for a in case["registry"].definitions])
            ).decode("ascii"),
            "valuation_approval": base64.b64encode(
                canonical_bytes(case["valuation_approval"].model_dump(mode="json"))
            ).decode("ascii"),
            "root_pins": base64.b64encode(canonical_bytes(updated_pins.model_dump(mode="json"))).decode("ascii"),
        },
    }
    signals = list(case["signals"])
    signals[2] = q_snap.root
    hist_trust = HistoryStatementTrust(
        policy_trust=case["policy_trust"],
        valuation_trust=case["valuation_trust"],
        root_trust=unified_trust,
        root_pins=updated_pins,
    )
    reconstructed = reconstruct_history_statement(bundle, verifier, hist_trust, signals, verified_at=case["now"] + 5)
    assert reconstructed[2] == q_snap.root

    # Missing quorum policy during historical review fails closed
    single_only_trust = HistoryStatementTrust(
        policy_trust=case["policy_trust"],
        valuation_trust=case["valuation_trust"],
        root_trust=case["root_trust"],
        root_pins=updated_pins,
    )
    with pytest.raises(ValueError, match="Missing root quorum policy"):
        reconstruct_history_statement(bundle, verifier, single_only_trust, signals, verified_at=case["now"] + 5)

    # Missing captured root source fails closed
    empty_roots_bundle = {**bundle, "records": [r for r in bundle["records"] if r["kind"] != QUORUM_HEAD_KIND]}
    with pytest.raises(ValueError, match="Expected exact captured source record"):
        reconstruct_history_statement(empty_roots_bundle, verifier, hist_trust, signals, verified_at=case["now"] + 5)
    assert hashlib.sha256(b"ok").hexdigest()


@pytest.mark.asyncio
async def test_issuance_scoping_resolved_replay_protection_and_status_pagination():
    from fastapi import HTTPException

    from src.storage.pilot import RecordConflict

    # 1. Issuance-root quorum enforces require_issuer BEFORE any halt side effect + issuer-scoped halt
    iss_policy, iss_keys = _make_quorum_policy(
        "vasp-a",
        "issuance-root",
        chain_id=11155111,
        registry_address="0x" + "1" * 40,
        not_before=500,
        not_after=5000,
        issuer_dids=("did:web:issuer-a.example", "did:web:issuer-b.example"),
    )
    scoped_admin = Principal(
        tenant_id="vasp-a",
        actor_id="issuer-a-admin",
        roles=("tenant:admin", "credential:issue", "evidence:decrypt"),
        issuer_dids=("did:web:issuer-a.example",),
    )
    full_admin = Principal(
        tenant_id="vasp-a",
        actor_id="all-issuers-admin",
        roles=("tenant:admin", "credential:issue", "evidence:read", "evidence:decrypt"),
        issuer_dids=("did:web:issuer-a.example", "did:web:issuer-b.example"),
    )

    def iss_snap(issuer_did: str, root: str) -> RootSnapshot:
        return RootSnapshot(
            tenant_id="vasp-a",
            chain_id=11155111,
            registry_address="0x" + "1" * 40,
            kind="issuance-root",
            issuer_did=issuer_did,
            revision=1,
            root=root,
            tree_depth=32,
            source_digest="a" * 64,
            issued_at=1000,
            expires_at=2000,
            key_id=iss_policy.authorities[0].key_id,
        )

    b_a1 = _quorum_bundle(iss_snap("did:web:issuer-a.example", "101"), iss_keys)
    b_a2 = _quorum_bundle(iss_snap("did:web:issuer-a.example", "102"), [iss_keys[1], iss_keys[2]])
    b_b1 = _quorum_bundle(iss_snap("did:web:issuer-b.example", "201"), iss_keys)
    b_b2 = _quorum_bundle(iss_snap("did:web:issuer-b.example", "202"), [iss_keys[1], iss_keys[2]])

    shared_records: dict = {}
    svc_scoped = QuorumRootService(MagicMock(), _cipher(), scoped_admin, iss_policy)
    svc_scoped._store = _FakePilotStore(scoped_admin, initial=shared_records)
    svc_scoped._store.records = shared_records

    # Scoped admin cannot halt issuer-b (403 BEFORE halt write!)
    with pytest.raises(HTTPException) as exc_403:
        await svc_scoped.publish(QuorumPublishRequest(candidates=(b_b1, b_b2), idempotency_key="unauth-halt"), now=1010)
    assert exc_403.value.status_code == 403
    assert not shared_records

    # Wrong kind candidate in issuance-root service rejected before halt
    wrong_kind_snap = RootSnapshot(
        tenant_id="vasp-a",
        chain_id=11155111,
        registry_address="0x" + "1" * 40,
        kind="sanctions-root",
        revision=1,
        root="999",
        tree_depth=20,
        source_digest="a" * 64,
        issued_at=1000,
        expires_at=2000,
        key_id=iss_policy.authorities[0].key_id,
    )
    with pytest.raises(QuorumError, match="canonical issuer identity"):
        await svc_scoped.publish(
            QuorumPublishRequest(candidates=(_quorum_bundle(wrong_kind_snap, iss_keys),), idempotency_key="wk"),
            now=1010,
        )

    # Mixed issuers in one batch rejected without halting
    svc_full = QuorumRootService(MagicMock(), _cipher(), full_admin, iss_policy)
    svc_full._store = _FakePilotStore(full_admin)
    svc_full._store.records = shared_records
    with pytest.raises(QuorumError, match="single issuer"):
        await svc_full.publish(QuorumPublishRequest(candidates=(b_a1, b_b1), idempotency_key="mix-iss"), now=1010)

    # Disagreement on issuer-a halts issuer-a ONLY; issuer-b still publishes cleanly!
    with pytest.raises(QuorumDisagreementError):
        await svc_full.publish(QuorumPublishRequest(candidates=(b_a1, b_a2), idempotency_key="halt-a"), now=1010)
    pub_b = await svc_full.publish(QuorumPublishRequest(candidates=(b_b1,), idempotency_key="pub-b"), now=1010)
    assert pub_b["status"] == "published"

    # clear_halt validation: requires issuer_did for issuance-root, printable ASCII reason
    with pytest.raises(ValueError, match="requires issuer_did"):
        await svc_full.clear_halt(now=1015)
    with pytest.raises(ValueError, match="printable ASCII"):
        await svc_full.clear_halt(now=1015, reason="bad\nnewline", issuer_did="did:web:issuer-a.example")

    cleared = await svc_full.clear_halt(now=1015, reason="resolved_a", issuer_did="did:web:issuer-a.example")
    assert cleared["status"] == "cleared"

    # Replaying the already-resolved in-batch conflict raises RecordConflict instead of re-halting!
    with pytest.raises(RecordConflict, match="already resolved"):
        await svc_full.publish(QuorumPublishRequest(candidates=(b_a1, b_a2), idempotency_key="replay-halt-a"), now=1016)
    halt_a_id = quorum_halt_record_id("issuance-root", 11155111, "0x" + "1" * 40, issuer_did="did:web:issuer-a.example")
    assert shared_records[(QUORUM_HALT_KIND, halt_a_id)][1]["halted"] is False

    # Post-publication conflict -> clear -> replaying that same resolved candidate raises RecordConflict (no re-halt!)
    with pytest.raises(QuorumDisagreementError):
        await svc_full.publish(QuorumPublishRequest(candidates=(b_b2,), idempotency_key="post-halt-b"), now=1017)
    await svc_full.clear_halt(now=1018, reason="resolved_b", issuer_did="did:web:issuer-b.example")
    with pytest.raises(RecordConflict, match="already resolved"):
        await svc_full.publish(QuorumPublishRequest(candidates=(b_b2,), idempotency_key="replay-post-b"), now=1019)

    # Non-issuance clear_halt rejects issuer_did
    s_policy, _ = _make_quorum_policy(
        "vasp-a",
        "sanctions-root",
        chain_id=11155111,
        registry_address="0x" + "1" * 40,
        not_before=500,
        not_after=5000,
    )
    svc_s = QuorumRootService(MagicMock(), _cipher(), full_admin, s_policy)
    with pytest.raises(ValueError, match="only valid"):
        await svc_s.clear_halt(now=1020, issuer_did="did:web:issuer-a.example")

    # Route validation: non-ASCII reason / missing issuer_did for issuance-root / extra issuer_did for sanctions -> 422
    # And status pagination handles >256 records + issuance-root per-head halted flag
    app = FastAPI()
    app.state.root_quorum_policies = {
        ("vasp-a", "issuance-root"): iss_policy,
        ("vasp-a", "sanctions-root"): s_policy,
    }
    app.state.db = SimpleNamespace(is_ready=True)
    app.state.record_cipher = _cipher()
    app.dependency_overrides[TenantPrincipalDependency] = lambda: full_admin
    app.dependency_overrides[quorum_route.pilot_quorum_limiter] = lambda: None
    app.include_router(quorum_route.router)
    client = TestClient(app)

    assert (
        client.post("/pilot/roots/quorum-clear-halt", json={"kind": "sanctions-root", "reason": "bad\x00"}).status_code
        == 422
    )
    assert (
        client.post(
            "/pilot/roots/quorum-clear-halt", json={"kind": "issuance-root", "issuer_did": "not-a-did"}
        ).status_code
        == 422
    )
    assert (
        client.post(
            "/pilot/roots/quorum-clear-halt",
            json={"kind": "issuance-root", "issuer_did": "issuer-a.example"},
        ).status_code
        == 422
    )
    with patch.object(QuorumRootService, "clear_halt", side_effect=ValueError("requires issuer_did")):
        assert client.post("/pilot/roots/quorum-clear-halt", json={"kind": "issuance-root"}).status_code == 422
    assert (
        client.post(
            "/pilot/roots/quorum-clear-halt",
            json={"kind": "sanctions-root", "issuer_did": "did:web:issuer-a.example"},
        ).status_code
        == 422
    )
    with patch.object(
        QuorumRootService,
        "clear_halt",
        new=AsyncMock(return_value={"status": "not_halted", "kind": "issuance-root"}),
    ):
        assert (
            client.post(
                "/pilot/roots/quorum-clear-halt",
                json={"kind": "issuance-root", "issuer_did": "did:web:issuer-a.example", "reason": "checked"},
            ).status_code
            == 200
        )

    # Pre-upgrade legacy issuer-less issuance halt blocks publication AND is clearable via issuer_did=None
    legacy_halt_id = quorum_halt_record_id("issuance-root", 11155111, "0x" + "1" * 40)
    shared_records[(QUORUM_HALT_KIND, legacy_halt_id)] = (1, {"halted": True, "kind": "issuance-root"})
    with pytest.raises(QuorumDisagreementError, match="halted"):
        await svc_full.publish(QuorumPublishRequest(candidates=(b_a1,), idempotency_key="blocked-by-legacy"), now=1020)
    cleared_legacy = await svc_full.clear_halt(now=1021, reason="legacy_migrated")
    assert cleared_legacy["status"] == "cleared"
    assert shared_records[(QUORUM_HALT_KIND, legacy_halt_id)][1]["halted"] is False

    # Cached idempotency retry of a post-publication conflict raises RecordConflict once cleared (not halted!)
    with pytest.raises(RecordConflict, match="already resolved"):
        await svc_full.publish(QuorumPublishRequest(candidates=(b_b2,), idempotency_key="post-halt-b"), now=1022)

    # Duplicate digest already in resolved_digests does not duplicate entries on subsequent clear
    with pytest.raises(QuorumDisagreementError):
        b_a3 = _quorum_bundle(iss_snap("did:web:issuer-a.example", "103"), iss_keys)
        b_a4 = _quorum_bundle(iss_snap("did:web:issuer-a.example", "104"), [iss_keys[1], iss_keys[2]])
        await svc_full.publish(QuorumPublishRequest(candidates=(b_a3, b_a4), idempotency_key="pre-head-a"), now=1023)

    # Seed >256 dummy root-quorum records so status pagination spans 2 pages and finds our head + pre-head halt
    paginated_records = dict(shared_records)
    for i in range(260):
        paginated_records[(QUORUM_HEAD_KIND, f"{i:064x}")] = (
            1,
            {"snapshot": {"kind": "issuer-root", "chain_id": 1, "registry_address": "0x" + "2" * 40, "root": "1"}},
        )
    paginated_store = _FakePilotStore(full_admin, initial=paginated_records)
    with patch.object(quorum_route, "PilotStore", return_value=paginated_store):
        st = client.get("/pilot/roots/quorum-status")
        assert st.status_code == 200
        assert st.json()["truncated"] is False
        iss_status = next(p for p in st.json()["policies"] if p["kind"] == "issuance-root")
        assert iss_status["halted"] is True
        assert iss_status["halted_issuers"] == ["did:web:issuer-a.example"]
        assert len(iss_status["heads"]) == 1
        assert iss_status["heads"][0]["issuer_did"] == "did:web:issuer-b.example"
        assert iss_status["heads"][0]["halted"] is False

    # Bounded page ceiling sets truncated=True when store exceeds _MAX_STATUS_PAGES * 256
    with (
        patch.object(quorum_route, "_MAX_STATUS_PAGES", 1),
        patch.object(quorum_route, "PilotStore", return_value=paginated_store),
    ):
        st_trunc = client.get("/pilot/roots/quorum-status")
        assert st_trunc.status_code == 200 and st_trunc.json()["truncated"] is True

    # Resolution markers ("r_...") immediately after a full halt page never trigger truncation
    exact_halt_page = {
        (QUORUM_HALT_KIND, f"{i:064x}"): (1, {"halted": False, "kind": "sanctions-root"}) for i in range(256)
    }
    exact_halt_page[(QUORUM_HALT_KIND, "r_" + "a" * 62)] = (1, {"resolved": True, "kind": "sanctions-root"})
    exact_store = _FakePilotStore(full_admin, initial=exact_halt_page)
    with (
        patch.object(quorum_route, "_MAX_STATUS_PAGES", 1),
        patch.object(quorum_route, "PilotStore", return_value=exact_store),
    ):
        st_exact = client.get("/pilot/roots/quorum-status")
        assert st_exact.status_code == 200 and st_exact.json()["truncated"] is False


@pytest.mark.asyncio
async def test_history_cli_accepts_root_quorum_policies_and_readiness_preserves_ping_on_timeout(current_case):
    import asyncio
    import contextlib

    from src.prover.history_cli import HistoryReviewerConfiguration
    from src.storage.database import probe_database_readiness

    case = current_case
    base_sanctions: RootSnapshot = case["sanctions"].snapshot
    q_policy, _ = _make_quorum_policy(
        base_sanctions.tenant_id,
        "sanctions-root",
        chain_id=base_sanctions.chain_id,
        registry_address=base_sanctions.registry_address,
        not_before=base_sanctions.issued_at - 10,
        not_after=base_sanctions.expires_at + 100,
    )
    active_pol = case["policy_trust"].for_transfer(
        case["transfer"], case["context"], tenant_id=base_sanctions.tenant_id, now=case["now"]
    )
    reviewer_cfg = HistoryReviewerConfiguration(
        binding={
            "tenant_id": base_sanctions.tenant_id,
            "receipt_id": "a" * 64,
            "reviewer_id": "rev-1",
            "key_id": "k1",
            "exported_at": case["now"],
        },
        artifact_manifest_digest="b" * 64,
        runtime_sha256="c" * 64,
        statement={
            "policies": (active_pol,),
            "policy_pins": (active_pol.digest,),
            "root_pins": case["root_pins"],
            "roots": tuple(case["root_trust"]._authorities),
            "root_quorum_policies": (q_policy,),
            "valuations": tuple(case["valuation_trust"]._authorities),
        },
    )
    built = reviewer_cfg.trust()
    assert (
        built["statement_trust"].root_trust.quorum_policy_for(
            tenant_id=base_sanctions.tenant_id,
            chain_id=base_sanctions.chain_id,
            registry_address=base_sanctions.registry_address,
            kind="sanctions-root",
        )
        == q_policy
    )

    # Outer deadline firing during schema_migrations still preserves checks["database"] == True
    async def slow_migration(sql, *args):
        if "schema_migrations" in sql:
            await asyncio.sleep(1)

    cur = SimpleNamespace(execute=AsyncMock(side_effect=slow_migration), fetchone=AsyncMock(return_value=(1,)))

    @contextlib.asynccontextmanager
    async def cursor():
        yield cur

    @contextlib.asynccontextmanager
    async def transaction():
        yield

    conn = SimpleNamespace(cursor=cursor, transaction=transaction)

    @contextlib.asynccontextmanager
    async def connection():
        yield conn

    db = SimpleNamespace(connection=connection)
    checks = {"database": False, "migration_history": False}
    with pytest.raises(TimeoutError):
        async with asyncio.timeout(0.02):
            await probe_database_readiness(db, expected_version=35, checks=checks)
    assert checks["database"] is True and checks["migration_history"] is False


@pytest.mark.asyncio
async def test_proof_inspection_enforces_legacy_issuer_less_halt(current_case):
    case = current_case
    iss_snap = case["issuance"].snapshot
    legacy_halt_id = quorum_halt_record_id(iss_snap.kind, iss_snap.chain_id, iss_snap.registry_address)

    svc = object.__new__(pi.ProofInspectionService)
    svc._principal = Principal(
        tenant_id=iss_snap.tenant_id, actor_id="op-1", roles=("proof:inspect", "evidence:decrypt")
    )
    svc._context = case["context"]
    svc._pins = case["root_pins"]
    policy_stub = SimpleNamespace(digest="p" * 64)
    svc._inputs = {
        "policy_trust": SimpleNamespace(for_transfer=lambda *_a, **_kw: policy_stub),
        "transfer": case["transfer"],
        "issuance": case["issuance"],
        "issuers": case["issuers"],
        "sanctions": case["sanctions"],
    }

    async def fake_read(kind, record_id):
        if kind == QUORUM_HALT_KIND and record_id == legacy_halt_id:
            return SimpleNamespace(revision=1, value={"halted": True})
        return None

    fake_tx = MagicMock(read=AsyncMock(side_effect=fake_read))
    with (
        patch.object(pi, "load_active_policy", AsyncMock(return_value=policy_stub)),
        patch.object(pi, "activation_scope", return_value="scope"),
        patch.object(pi, "load_unrevoked_enrollment", AsyncMock(return_value="cred-ok")),
    ):
        with pytest.raises(RootTrustError, match="halted"):
            await svc._load_current_credential(fake_tx, "cred-1", now=case["now"])


@pytest.mark.asyncio
async def test_probe_database_readiness_preserves_connectivity_on_migration_query_failure():
    import contextlib

    from src.storage.database import probe_database_readiness

    calls = 0

    async def execute(sql, *args):
        nonlocal calls
        calls += 1
        if "schema_migrations" in sql:
            raise RuntimeError("relation schema_migrations does not exist")

    cur = SimpleNamespace(execute=AsyncMock(side_effect=execute), fetchone=AsyncMock(return_value=(1,)))

    @contextlib.asynccontextmanager
    async def cursor():
        yield cur

    @contextlib.asynccontextmanager
    async def transaction():
        yield

    conn = SimpleNamespace(cursor=cursor, transaction=transaction)

    @contextlib.asynccontextmanager
    async def connection():
        yield conn

    db = SimpleNamespace(connection=connection)
    db_ok, mig_ok = await probe_database_readiness(db, expected_version=35)
    assert db_ok is True and mig_ok is False
