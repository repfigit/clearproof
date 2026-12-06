# SPDX-License-Identifier: Apache-2.0
"""Real PostgreSQL upgrade-compatibility tests for W3-#1 (consumption backfill) and W3-#2 (legacy quorum heads)."""

from __future__ import annotations

import base64
import hashlib
import os
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from eth_account import Account

from src.auth.principal import Principal
from src.protocol.canonical import canonical_bytes, record_digest
from src.protocol.enrollment import EnrollmentConsent
from src.protocol.root_quorum import (
    QuorumAttestedRoot,
    QuorumDisagreementError,
    RootQuorumPolicy,
    sign_operator_attestation,
)
from src.protocol.root_snapshot import RootAuthority, RootSnapshot, RootTrustError, RootTrustStore, root_scope_id
from src.protocol.transfer import Participant, Transfer, Valuation, VerificationContext
from src.prover.history_statement import HistoryStatementTrust, reconstruct_history_statement
from src.services.authorization_evidence import retain_authorization_evidence
from src.services.policy_activation import activation_scope
from src.services.proof_inspection import CurrentStatementConfiguration, ProofInspectionService
from src.services.quorum_roots import (
    QUORUM_HEAD_KIND,
    QuorumPublishRequest,
    QuorumRootService,
    quorum_head_record_id,
)
from src.services.transfer_consumption_backfill import TransferConsumptionBackfillService
from src.storage.pilot import PilotStore, RecordConflict, ReplayConflict, TransferConsumptionIndexIncomplete
from tests.integration.test_pilot_storage import cipher
from tests.integration.test_pilot_storage import db as db  # noqa: F401
from tests.unit.test_pilot_current import current_case as current_case  # noqa: F401

pytestmark = pytest.mark.skipif(not os.getenv("DATABASE_URL"), reason="requires PostgreSQL")


def _admin_principal(tenant_id: str = "tenant-upg") -> Principal:
    return Principal(
        tenant_id=tenant_id,
        actor_id="admin-upg",
        roles=(
            "tenant:admin",
            "credential:issue",
            "proof:generate",
            "proof:inspect",
            "proof:consume",
            "policy:approve",
            "policy:activate",
            "policy:read",
            "evidence:decrypt",
            "evidence:read",
            "evidence:export",
        ),
        issuer_dids=("did:web:issuer.example",),
    )


def _make_retained_proof(tenant_id: str, transfer_id: str, nullifier_int: int) -> tuple[str, str, str, dict]:
    proof_bytes = f"proof-{transfer_id}-{nullifier_int}".encode("utf-8")
    asset_id = "eip155:11155111/erc20:0x" + "aa" * 20
    transfer = Transfer(
        schema_version="clearproof-transfer-v1",
        tenant_id=tenant_id,
        transfer_id=transfer_id,
        nonce=hashlib.sha256(transfer_id.encode("utf-8")).hexdigest(),
        originator=Participant(wallet="0x" + "11" * 20, kind="vasp", vasp_did="did:web:orig.example"),
        beneficiary=Participant(wallet="0x" + "22" * 20, kind="vasp", vasp_did="did:web:ben.example"),
        asset_id=asset_id,
        asset_registry_digest="34" * 32,
        amount_base_units="1000000",
        valuation=Valuation(
            schema_version="clearproof-valuation-v1",
            asset_id=asset_id,
            currency="USD",
            numerator="1",
            denominator="10000",
            observed_at=900,
            expires_at=3000,
            source_id="oracle-1",
            source_evidence_digest="56" * 32,
        ),
        usd_cents="100",
        jurisdiction="US",
        policy_digest="78" * 32,
        created_at=1000,
        expires_at=2000,
    )
    context = VerificationContext(
        schema_version="clearproof-verification-context-v1",
        tenant_id=tenant_id,
        transfer_digest=transfer.digest,
        deployment_chain_id="11155111",
        deployment_address="0x" + "33" * 20,
        policy_digest="78" * 32,
        artifact_manifest_digest="9a" * 32,
        proof_profile="pilot-transfer-v3",
        sanctions_snapshot_digest="3" * 64,
        issuer_snapshot_digest="2" * 64,
        issuance_snapshot_digest="1" * 64,
        revocation_snapshot_digest="4" * 64,
        evaluated_at=1000,
        max_transfer_age_seconds=300,
    )
    signals = ["1", "2", "3", str(nullifier_int), "5", "2000", "7", "8"]
    envelope = {"v": 2, "aad": "00" * 32, "tid": transfer_id}
    req = {
        "credential_id": "aa" * 32,
        "proof_digest": hashlib.sha256(proof_bytes).hexdigest(),
        "signals": signals,
        "fact_ids": [],
        "transfer_digest": transfer.digest,
        "context_digest": context.digest,
        "recipient_key_id": "ee" * 32,
        "information_signature_digest": "ff" * 32,
    }
    envelope_digest = record_digest("clearproof/pilot-envelope/v1", envelope)
    proof_id = record_digest("clearproof/authorized-proof/v1", {**req, "envelope_digest": envelope_digest})
    nullifier = format(nullifier_int, "064x")
    stored = {
        "schema_version": "clearproof-retained-proof-v1",
        **req,
        "proof_base64": base64.b64encode(proof_bytes).decode("ascii"),
        "recipient_envelope": envelope,
        "transfer": transfer.model_dump(mode="json"),
        "context": context.model_dump(mode="json"),
    }
    return nullifier, proof_id, transfer.digest, stored


async def test_w3_1_pre_upgrade_consumptions_fail_closed_and_backfill_enforces_replay(db):
    p = _admin_principal("tenant-w3-1")
    c = cipher()
    store = PilotStore(db, c, p)

    n1, pid1, td1, proof1 = _make_retained_proof(p.tenant_id, "tx-pre-1", 101)
    n2, pid2, td2, proof2 = _make_retained_proof(p.tenant_id, "tx-pre-2", 102)
    n3, pid3, td3, proof3 = _make_retained_proof(p.tenant_id, "tx-new-3", 103)
    n_replay, pid_replay, _td_dup, proof_replay = _make_retained_proof(p.tenant_id, "tx-pre-1", 104)

    # Seed pre-upgrade state: Format 3 (current) + Format 2 (65bdb46, no information_signature_digest)
    # proof records + pilot_consumptions rows, NO pilot_transfer_consumptions rows.
    proof2_v2 = {k: v for k, v in proof2.items() if k != "information_signature_digest"}
    req2_v2 = {
        k: proof2_v2[k]
        for k in (
            "credential_id",
            "proof_digest",
            "signals",
            "fact_ids",
            "transfer_digest",
            "context_digest",
            "recipient_key_id",
        )
    }
    pid2_v2 = record_digest(
        "clearproof/authorized-proof/v1",
        {**req2_v2, "envelope_digest": record_digest("clearproof/pilot-envelope/v1", proof2_v2["recipient_envelope"])},
    )
    async with store.transaction() as tx:
        await tx.put("proof", pid1, proof1)
        await tx.put("proof", pid2_v2, proof2_v2)
        await tx.put("proof", pid3, proof3)
        await tx.put("proof", pid_replay, proof_replay)
    async with db.connection() as conn:
        await conn.execute(
            "INSERT INTO pilot_consumptions (tenant_id, nullifier, proof_id) VALUES (%s, %s, %s), (%s, %s, %s)",
            (p.tenant_id, n1, pid1, p.tenant_id, n2, pid2_v2),
        )

    # Before backfill: is_transfer_authorized AND consume MUST fail closed with TransferConsumptionIndexIncomplete.
    async with store.transaction() as tx:
        with pytest.raises(TransferConsumptionIndexIncomplete):
            await tx.is_transfer_authorized(td1)
    async with store.transaction() as tx:
        with pytest.raises(TransferConsumptionIndexIncomplete):
            await tx.consume(n_replay, pid_replay, transfer_digest=td1)

    # Storage-level validation checks on unindexed_consumptions and index_transfer_consumption
    async with store.transaction() as tx:
        with pytest.raises(ValueError, match="Invalid transfer consumption backfill page"):
            await tx.unindexed_consumptions(limit=0)
        with pytest.raises(ValueError, match="Invalid transfer consumption backfill page"):
            await tx.unindexed_consumptions(after="bad")
        with pytest.raises(ValueError, match="Expected canonical 32-byte nullifier"):
            await tx.index_transfer_consumption("bad", td1)
        with pytest.raises(RecordConflict, match="Consumption record does not exist"):
            await tx.index_transfer_consumption(n3, td3)

    svc = TransferConsumptionBackfillService(db, c, p)

    # Skipping page 1 (starting after n1) indexes n2 only and CANNOT report index_complete=True.
    skipped = await svc.backfill_page(after=n1, limit=1)
    assert skipped == {"validated_records": 1, "next_cursor": None, "index_complete": False}

    # Authorizations STILL fail closed while n1 remains unindexed.
    async with store.transaction() as tx:
        with pytest.raises(TransferConsumptionIndexIncomplete):
            await tx.is_transfer_authorized(td1)

    # Backfill remaining row (n1) completes the index.
    done = await svc.backfill_page(limit=1)
    assert done == {"validated_records": 1, "next_cursor": None, "index_complete": True}

    # Re-running backfill when complete is an idempotent no-op.
    noop = await svc.backfill_page(limit=64)
    assert noop == {"validated_records": 0, "next_cursor": None, "index_complete": True}

    # Idempotent index_transfer_consumption returns False on same digest, RecordConflict on mismatched digest.
    async with store.transaction() as tx:
        assert await tx.index_transfer_consumption(n1, td1) is False
        with pytest.raises(RecordConflict, match="mismatch for nullifier"):
            await tx.index_transfer_consumption(n1, td3)

    # Now pre-upgrade transfer T1 is protected against a second holder nullifier!
    async with store.transaction() as tx:
        assert await tx.is_transfer_authorized(td1) is True
        assert await tx.is_transfer_authorized(td2) is True
        assert await tx.is_transfer_authorized(td3) is False
    async with store.transaction() as tx:
        with pytest.raises(ReplayConflict, match="Transfer is already authorized"):
            await tx.consume(n_replay, pid_replay, transfer_digest=td1)

    # Genuinely new transfer T3 succeeds!
    async with store.transaction() as tx:
        await tx.consume(n3, pid3, transfer_digest=td3)
    async with store.transaction() as tx:
        assert await tx.is_transfer_authorized(td3) is True

    # Pre-upgrade duplicate transfer conflict (two unindexed consumptions for same transfer_digest)
    # surfaces ReplayConflict during backfill instead of silently dropping the row.
    async with db.connection() as conn:
        await conn.execute(
            "INSERT INTO pilot_consumptions (tenant_id, nullifier, proof_id) VALUES (%s, %s, %s)",
            (p.tenant_id, n_replay, pid_replay),
        )
    with pytest.raises(ReplayConflict, match="Pre-upgrade duplicate transfer authorization"):
        await svc.backfill_page(limit=10)


async def test_w3_1_backfill_multi_page_cursor_progression(db):
    p = _admin_principal("tenant-w3-1-pages")
    c = cipher()
    store = PilotStore(db, c, p)

    items = [_make_retained_proof(p.tenant_id, f"tx-pg-{i}", 200 + i) for i in range(3)]
    async with store.transaction() as tx:
        for _n, pid, _td, proof in items:
            await tx.put("proof", pid, proof)
    async with db.connection() as conn:
        for n, pid, _td, _proof in items:
            await conn.execute(
                "INSERT INTO pilot_consumptions (tenant_id, nullifier, proof_id) VALUES (%s, %s, %s)",
                (p.tenant_id, n, pid),
            )

    svc = TransferConsumptionBackfillService(db, c, p)
    p1 = await svc.backfill_page(limit=2)
    assert p1["validated_records"] == 2
    assert p1["next_cursor"] is not None
    assert p1["index_complete"] is False

    p2 = await svc.backfill_page(after=p1["next_cursor"], limit=2)
    assert p2["validated_records"] == 1
    assert p2["next_cursor"] is None
    assert p2["index_complete"] is True


async def test_w3_2_legacy_quorum_head_inspection_halt_and_adoption_pg(db):
    p_base = _admin_principal("tenant-w3-2")
    c = cipher()
    store = PilotStore(db, c, p_base)

    keys = [Ed25519PrivateKey.generate() for _ in range(3)]
    authorities = tuple(
        RootAuthority(
            tenant_id=p_base.tenant_id,
            chain_id=11155111,
            registry_address="0x" + "1" * 40,
            kinds=("sanctions-root",),
            public_key=k.public_key().public_bytes_raw().hex(),
            not_before=900,
            not_after=5000,
        )
        for k in keys
    )
    policy = RootQuorumPolicy(
        tenant_id=p_base.tenant_id,
        chain_id=11155111,
        registry_address="0x" + "1" * 40,
        kind="sanctions-root",
        threshold=2,
        max_staleness_seconds=600,
        authorities=authorities,
    )

    def make_snap(rev: int, root: str, issued: int, prev: str | None = None) -> RootSnapshot:
        return RootSnapshot(
            tenant_id=p_base.tenant_id,
            chain_id=11155111,
            registry_address="0x" + "1" * 40,
            kind="sanctions-root",
            revision=rev,
            previous_digest=prev,
            root=root,
            tree_depth=20,
            source_digest=f"{rev:064x}",
            issued_at=issued,
            expires_at=issued + 1000,
            key_id=authorities[0].key_id,
        )

    def make_bundle(snap: RootSnapshot, signers=None) -> QuorumAttestedRoot:
        chosen = keys[:2] if signers is None else signers
        return QuorumAttestedRoot(
            snapshot=snap,
            attestations=tuple(sign_operator_attestation(snap, k, signed_at=snap.issued_at) for k in chosen),
        )

    s1 = make_snap(1, "111", 1000)
    s2 = make_snap(2, "222", 1010, prev=s1.digest)
    s2_conflict = make_snap(2, "299", 1010, prev=s1.digest)
    s3 = make_snap(3, "333", 1020, prev=s2.digest)
    s4 = make_snap(4, "444", 1030, prev=s3.digest)

    b1, b2, b2_conflict, b3, b4 = map(make_bundle, (s1, s2, s2_conflict, s3, s4))
    legacy_id = root_scope_id(s1)
    canon_id = quorum_head_record_id(s1)

    # Seed pre-upgrade state (matching commit 765fa7a): rev 1 and rev 2 stored under kind="sanctions-root".
    async with store.transaction() as tx:
        await tx.put("sanctions-root", legacy_id, b1.model_dump(mode="json"))
        await tx.put("sanctions-root", legacy_id, b2.model_dump(mode="json"), expected_revision=1)
        assert await tx.read(QUORUM_HEAD_KIND, canon_id) is None

    # tx.adopt_quorum_head enforces kind, scope binding, revision >= 2, legacy presence,
    # legacy quorum schema, and exact successor revision == legacy.revision + 1 at storage layer.
    async with store.transaction() as tx:
        with pytest.raises(ValueError, match="Invalid legacy quorum root kind"):
            await tx.adopt_quorum_head(
                canon_id, b2.model_dump(mode="json"), legacy_kind="proof", legacy_record_id=legacy_id, revision=3
            )
        with pytest.raises(ValueError, match="does not match legacy scope"):
            await tx.adopt_quorum_head(
                "0" * 64,
                b3.model_dump(mode="json"),
                legacy_kind="sanctions-root",
                legacy_record_id=legacy_id,
                revision=3,
            )
        with pytest.raises(ValueError, match="at least two"):
            await tx.adopt_quorum_head(
                canon_id,
                b2.model_dump(mode="json"),
                legacy_kind="sanctions-root",
                legacy_record_id=legacy_id,
                revision=1,
            )
        # Cannot skip from legacy rev 2 to rev 9 directly at storage layer!
        with pytest.raises(RecordConflict, match="extend the retained legacy revision"):
            await tx.adopt_quorum_head(
                canon_id,
                b3.model_dump(mode="json"),
                legacy_kind="sanctions-root",
                legacy_record_id=legacy_id,
                revision=9,
            )
        # Cannot adopt with an invalid payload or a payload whose revision/predecessor disagrees with revision=3!
        with pytest.raises(RecordConflict, match="payload is invalid"):
            await tx.adopt_quorum_head(
                canon_id,
                {"schema_version": "clearproof-root-quorum-v1"},
                legacy_kind="sanctions-root",
                legacy_record_id=legacy_id,
                revision=3,
            )
        with pytest.raises(RecordConflict, match="does not extend legacy root"):
            await tx.adopt_quorum_head(
                canon_id,
                b2.model_dump(mode="json"),
                legacy_kind="sanctions-root",
                legacy_record_id=legacy_id,
                revision=3,
            )
        # Cannot adopt from a non-quorum single-operator root record!
        non_q_scope = "9" * 64
        non_q_canon = record_digest("clearproof/root-quorum-head/v1", {"kind": "issuer-root", "scope": non_q_scope})
        await tx.put("issuer-root", non_q_scope, {"snapshot": s1.model_dump(mode="json"), "signature": "00" * 64})
        with pytest.raises(RecordConflict, match="not a quorum-attested root"):
            await tx.adopt_quorum_head(
                non_q_canon,
                b2.model_dump(mode="json"),
                legacy_kind="issuer-root",
                legacy_record_id=non_q_scope,
                revision=2,
            )

    svc = QuorumRootService(db, c, p_base, policy)

    # Cannot reset a legacy rev-2 quorum head back to rev 1
    with pytest.raises(RecordConflict, match="predecessor"):
        await svc.publish(QuorumPublishRequest(candidates=(b1,), idempotency_key="reset-rev1"), now=1015)

    # Conflicting rev 2 against legacy rev 2 triggers durable disagreement halt!
    with pytest.raises(QuorumDisagreementError):
        await svc.publish(QuorumPublishRequest(candidates=(b2_conflict,), idempotency_key="conflict-rev2"), now=1015)

    cleared = await svc.clear_halt(now=1018, reason="operator_verified_rev2")
    assert cleared["status"] == "cleared"

    # Valid rev 3 adopts canonical root-quorum head at revision=3 cleanly!
    res3 = await svc.publish(QuorumPublishRequest(candidates=(b3,), idempotency_key="pub-rev3"), now=1025)
    assert res3["revision"] == 3
    assert res3["root"] == "333"

    async with store.transaction() as tx:
        canon_head = await tx.read(QUORUM_HEAD_KIND, canon_id)
        assert canon_head is not None and canon_head.revision == 3
        # Calling adopt_quorum_head once canonical head exists fails with RecordConflict
        with pytest.raises(RecordConflict, match="already exists"):
            await tx.adopt_quorum_head(
                canon_id,
                b4.model_dump(mode="json"),
                legacy_kind="sanctions-root",
                legacy_record_id=legacy_id,
                revision=3,
            )

    # Subsequent rev 4 advances normally on canonical root-quorum head via expected_revision=3!
    res4 = await svc.publish(QuorumPublishRequest(candidates=(b4,), idempotency_key="pub-rev4"), now=1035)
    assert res4["revision"] == 4
    assert res4["root"] == "444"
    async with store.transaction() as tx:
        assert (await tx.read(QUORUM_HEAD_KIND, canon_id)).revision == 4
        # Historical legacy rev 2 remains immutable for historical evidence export
        assert (await tx.read("sanctions-root", legacy_id, revision=2)).revision == 2


async def test_w3_2_legacy_quorum_inspection_evidence_and_history_reconstruction_pg(db, current_case):
    """Pre-upgrade legacy quorum head works across inspection, authorization evidence, and history reconstruction,
    and stale legacy rev 2 is rejected once canonical rev 3 is adopted."""
    case = current_case
    base_sanctions: RootSnapshot = case["sanctions"].snapshot
    tenant_id = base_sanctions.tenant_id
    p = _admin_principal(tenant_id)
    p = Principal(
        tenant_id=tenant_id,
        actor_id="admin-upg",
        roles=p.roles,
        issuer_dids=(case["credential"].issuer_did,),
    )
    c = cipher()
    store = PilotStore(db, c, p)

    keys = [Ed25519PrivateKey.generate() for _ in range(3)]
    authorities = tuple(
        RootAuthority(
            tenant_id=tenant_id,
            chain_id=base_sanctions.chain_id,
            registry_address=base_sanctions.registry_address,
            kinds=("sanctions-root",),
            public_key=k.public_key().public_bytes_raw().hex(),
            not_before=base_sanctions.issued_at - 10,
            not_after=base_sanctions.expires_at + 1000,
        )
        for k in keys
    )
    q_policy = RootQuorumPolicy(
        tenant_id=tenant_id,
        chain_id=base_sanctions.chain_id,
        registry_address=base_sanctions.registry_address,
        kind="sanctions-root",
        threshold=2,
        max_staleness_seconds=600,
        authorities=authorities,
    )
    s1 = base_sanctions.model_copy(
        update={
            "revision": 1,
            "previous_digest": None,
            "key_id": authorities[0].key_id,
            "issued_at": base_sanctions.issued_at - 5,
        }
    )
    s2 = base_sanctions.model_copy(
        update={
            "revision": 2,
            "previous_digest": s1.digest,
            "key_id": authorities[0].key_id,
        }
    )
    s3 = base_sanctions.model_copy(
        update={
            "revision": 3,
            "previous_digest": s2.digest,
            "issued_at": base_sanctions.issued_at + 5,
            "expires_at": base_sanctions.expires_at + 5,
            "key_id": authorities[0].key_id,
        }
    )

    def make_bundle(snap: RootSnapshot) -> QuorumAttestedRoot:
        return QuorumAttestedRoot(
            snapshot=snap,
            attestations=tuple(sign_operator_attestation(snap, k, signed_at=snap.issued_at) for k in keys[:2]),
        )

    b1, b2, b3 = make_bundle(s1), make_bundle(s2), make_bundle(s3)
    wallet = Account.from_key(bytes([9]) * 32)
    cred_v = type(case["credential"]).model_validate(
        {**case["credential"].model_dump(), "subject_wallet": wallet.address.lower()}
    )
    transfer_v = type(case["transfer"]).model_validate(
        {
            **case["transfer"].model_dump(),
            "originator": {**case["transfer"].originator.model_dump(), "wallet": wallet.address.lower()},
        }
    )
    updated_context = type(case["context"]).model_validate(
        {
            **case["context"].model_dump(),
            "sanctions_snapshot_digest": s2.digest,
            "transfer_digest": transfer_v.digest,
        }
    )
    updated_pins = case["root_pins"].model_copy(update={"sanctions_digest": s2.digest})
    updated_root_trust = RootTrustStore(list(case["root_trust"]._authorities), quorum_policies=[q_policy])

    # Seed tenant records: enrollment, active policy, signed issuance & issuers roots,
    # and LEGACY quorum sanctions-root at rev 1 & rev 2 (NO root-quorum record!).
    consent = EnrollmentConsent(
        credential=cred_v,
        chain_id=updated_pins.chain_id,
        registry_address=updated_pins.registry_address,
        consent_expires_at=cred_v.issued_at + 300,
    )
    signed_consent = wallet.sign_message(consent.signing_message()).signature.hex()
    if not signed_consent.startswith("0x"):
        signed_consent = "0x" + signed_consent
    enrollment_record = {
        "schema_version": "clearproof-enrolled-credential-v1",
        "consent": consent.model_dump(mode="json"),
        "signature": signed_consent,
        "credential_commitment": cred_v.commitment,
        "accepted_at": cred_v.issued_at,
    }
    active_policy = case["policy_trust"].for_transfer(transfer_v, updated_context, tenant_id=tenant_id, now=case["now"])
    policy_scope = activation_scope(active_policy)
    legacy_sanctions_id = root_scope_id(s2)

    async with store.transaction() as tx:
        await tx.put("credential", cred_v.credential_nonce, enrollment_record)
        await tx.put(
            "policy",
            active_policy.digest,
            {
                "schema_version": "clearproof-policy-approval-v1",
                "policy": active_policy.model_dump(mode="json"),
                "approved_at": cred_v.issued_at,
                "approved_by": p.actor_id,
                "reviewed_cases": [],
            },
        )
        await tx.put(
            "policy-activation",
            policy_scope,
            {
                "schema_version": "clearproof-policy-activation-v1",
                "scope_digest": policy_scope,
                "revision": 1,
                "policy_digest": active_policy.digest,
                "activated_at": cred_v.issued_at,
            },
        )
        await tx.put(
            "issuance-root", root_scope_id(case["issuance"].snapshot), case["issuance"].model_dump(mode="json")
        )
        await tx.put("issuer-root", root_scope_id(case["issuers"].snapshot), case["issuers"].model_dump(mode="json"))
        # Legacy quorum rev 1 & rev 2 at ("sanctions-root", legacy_sanctions_id)
        await tx.put("sanctions-root", legacy_sanctions_id, b1.model_dump(mode="json"))
        await tx.put("sanctions-root", legacy_sanctions_id, b2.model_dump(mode="json"), expected_revision=1)

    config_v2 = CurrentStatementConfiguration(
        transfer=transfer_v,
        context=updated_context,
        registry=case["registry"],
        policy_trust=case["policy_trust"],
        valuation_approval=case["valuation_approval"],
        valuation_trust=case["valuation_trust"],
        root_trust=updated_root_trust,
        root_pins=updated_pins,
        issuance=case["issuance"],
        issuers=case["issuers"],
        sanctions=b2,
    )
    verifier = (
        case["verifier"] if "verifier" in case else SimpleNamespace(artifacts=case["artifacts"], bundle=b"runtime")
    )
    inspector = ProofInspectionService(db, c, p, verifier, config_v2)

    # 1. ProofInspectionService loads legacy rev 2 quorum head cleanly AND retain_authorization_evidence pins it!
    async with store.transaction() as tx:
        loaded_cred = await inspector._load_current_credential(tx, cred_v.credential_nonce, now=case["now"])
        assert loaded_cred.credential_nonce == cred_v.credential_nonce
        evidence_id = await retain_authorization_evidence(
            tx,
            inputs=inspector._inputs,
            verifier=verifier,
            credential_id=cred_v.credential_nonce,
            fact_ids=(),
            policy=active_policy,
            now=case["now"],
        )
        manifest = await tx.get("authorization-evidence", evidence_id)
        assert any(
            ref["kind"] == "sanctions-root" and ref["record_id"] == legacy_sanctions_id and ref["revision"] == 2
            for ref in manifest["records"]
        )
        # Reconstruct bundle records and verify reconstruct_history_statement parses legacy quorum record!
        captured_records = []
        for ref in manifest["records"]:
            row = await tx.read(ref["kind"], ref["record_id"], revision=ref["revision"])
            assert row is not None
            captured_records.append({**ref, "value": row.value})

    bundle = {
        "proof": {
            "credential_id": cred_v.credential_nonce,
            "transfer": transfer_v.model_dump(mode="json"),
            "context": updated_context.model_dump(mode="json"),
        },
        "receipt": {"authorized_at": case["now"]},
        "records": captured_records,
        "configuration_base64": {
            "root_pins": base64.b64encode(canonical_bytes(updated_pins.model_dump(mode="json"))).decode("ascii"),
            "asset_registry": base64.b64encode(
                canonical_bytes([a.model_dump(mode="json") for a in case["registry"].definitions])
            ).decode("ascii"),
            "valuation_approval": base64.b64encode(
                canonical_bytes(case["valuation_approval"].model_dump(mode="json"))
            ).decode("ascii"),
        },
    }
    history_trust = HistoryStatementTrust(
        policy_trust=case["policy_trust"],
        valuation_trust=case["valuation_trust"],
        root_trust=updated_root_trust,
        root_pins=updated_pins,
    )
    signals = list(case["signals"])
    signals[2] = s2.root
    reconstructed = reconstruct_history_statement(bundle, verifier, history_trust, signals, verified_at=case["now"])
    assert len(reconstructed) == len(signals)

    # 2. Publish rev 3 -> adopts canonical root-quorum at rev 3.
    #    Now stale legacy rev 2 is REJECTED by ProofInspectionService (no downgrade!).
    q_svc = QuorumRootService(db, c, p, q_policy)
    res3 = await q_svc.publish(QuorumPublishRequest(candidates=(b3,), idempotency_key="migrate-rev3"), now=s3.issued_at)
    assert res3["revision"] == 3

    async with store.transaction() as tx:
        with pytest.raises(RootTrustError, match="Retained root head differs"):
            await inspector._load_current_credential(tx, cred_v.credential_nonce, now=case["now"])
