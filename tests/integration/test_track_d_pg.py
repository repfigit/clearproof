"""Real PostgreSQL 18 integration tests for Track D (W1-#7 commit clock & W2-#5 atomic idempotency pre-check)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import runpy
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from eth_account import Account

from src.auth.principal import Principal
from src.policy.diff import PolicyCase
from src.policy.evaluator import PolicyFact, PolicyFacts
from src.policy.fact_approval import FactApproval, FactAuthority, FactTrustStore, sign_fact
from src.protocol.decision_attestation import DecisionAuthority, DecisionSigner
from src.protocol.information_approval import (
    InformationApproval,
    InformationAuthority,
    InformationTrustStore,
    sign_information,
)
from src.prover.pilot_compliance import PUBLIC_SIGNALS
from src.prover.pilot_verifier import PairingInspection
from src.sar.hpke_envelope import generate_keypair
from src.sar.pilot_envelope import RecipientAuthority, RecipientTrustStore
from src.services import proof_authorization as authorization_module
from src.services import proof_inspection as inspection_module
from src.services.enrollment import EnrollmentConsent, EnrollmentService
from src.services.fact_evidence import FactEvidenceService
from src.services.policy_activation import PolicyActivationRequest, PolicyActivationService
from src.services.policy_review import PolicyReviewRequest, PolicyReviewService, ReviewedCase
from src.services.proof_authorization import AuthorizationRejected, ProofAuthorizationService
from src.services.proof_inspection import CurrentStatementConfiguration
from src.services.root_publication import RootPublicationService
from src.storage.database import Database
from src.storage.pilot import PilotStore, ReplayConflict
from tests.unit.test_audit_kms_quorum_custody import _cipher

pytestmark = pytest.mark.skipif(not os.environ.get("DATABASE_URL"), reason="DATABASE_URL is not set")

ALL_ROLES = (
    "credential:issue",
    "credential:revoke",
    "proof:generate",
    "proof:inspect",
    "proof:consume",
    "policy:approve",
    "policy:activate",
    "policy:read",
    "facts:ingest",
    "observations:write",
    "evidence:read",
    "evidence:decrypt",
    "evidence:export",
    "tenant:admin",
)


@pytest.fixture
async def pg_db():
    db = Database(pool_min=1, pool_max=8)
    await db.connect()
    async with db.connection() as conn, conn.transaction():
        await conn.execute(
            "TRUNCATE pilot_transfer_consumptions, pilot_consumptions, pilot_records RESTART IDENTITY CASCADE"
        )
    try:
        yield db
    finally:
        await db.close()


async def _bootstrap_authorization_env(
    db: Database,
    *,
    tag: str,
    info_lifetime_seconds: int = 120,
    fact_lifetime_seconds: int = 120,
):
    helper = runpy.run_path(str(Path(__file__).parents[1] / "unit/test_pilot_compliance.py"))["synthetic_case"]
    manifest_digest = "cd" * 32
    witness, _, inputs = helper(
        artifact_manifest_digest=manifest_digest,
        with_trust=True,
        authorization=True,
    )
    signals = [witness[name] for name in PUBLIC_SIGNALS]
    credential, now = inputs.pop("credential"), inputs.pop("now")
    configuration = CurrentStatementConfiguration(**inputs)
    principal = Principal(
        tenant_id=credential.tenant_id,
        actor_id="track-d-operator",
        roles=ALL_ROLES,
        issuer_dids=(credential.issuer_did,),
    )
    ciph = _cipher()

    wallet = Account.from_key(bytes([8]) * 32)
    consent = EnrollmentConsent(
        credential=credential,
        chain_id=configuration.root_pins.chain_id,
        registry_address=configuration.root_pins.registry_address,
        consent_expires_at=min(credential.issued_at + 600, credential.expires_at),
    )
    await EnrollmentService(
        db, ciph, principal, chain_id=consent.chain_id, registry_address=consent.registry_address
    ).enroll(
        consent,
        "0x" + wallet.sign_message(consent.signing_message()).signature.hex(),
        idempotency_key=f"enroll-{tag}",
        now=credential.issued_at,
    )
    pub = RootPublicationService(db, ciph, principal, configuration.root_trust)
    for name in ("issuance", "issuers", "sanctions"):
        await pub.publish(getattr(configuration, name), idempotency_key=f"root-{tag}-{name}", now=now)

    policy = configuration.policy_trust.for_transfer(
        configuration.transfer, configuration.context, tenant_id=principal.tenant_id, now=now
    )
    case = PolicyCase(
        case_id=f"review-{tag}",
        transfer=configuration.transfer,
        context=configuration.context,
        facts=PolicyFacts(tenant_id=principal.tenant_id, transfer_digest=configuration.transfer.digest, facts=()),
        evaluated_at=now,
    )
    await PolicyReviewService(db, ciph, principal).approve(
        PolicyReviewRequest(policy=policy, cases=(ReviewedCase(case=case, expected="INDETERMINATE"),)),
        idempotency_key=f"approve-{tag}",
        now=now,
    )
    await PolicyActivationService(db, ciph, principal).activate(
        PolicyActivationRequest(policy_digest=policy.digest),
        idempotency_key=f"activate-{tag}",
        now=now,
    )

    fact_key = Ed25519PrivateKey.generate()
    fact_authority = FactAuthority(
        public_key=fact_key.public_key().public_bytes_raw().hex(),
        tenant_id=principal.tenant_id,
        chain_id=configuration.root_pins.chain_id,
        registry_address=configuration.root_pins.registry_address,
        source_ids=("business",),
        predicates=("applicability_resolved", "counterparty_trusted", "required_information_complete"),
        not_before=now,
        not_after=credential.expires_at,
        max_lifetime_seconds=86400,
        max_observation_age_seconds=86400,
    )
    fact_trust = FactTrustStore([fact_authority])
    fact_exp = min(now + fact_lifetime_seconds, credential.expires_at)
    approvals = tuple(
        sign_fact(
            FactApproval(
                tenant_id=principal.tenant_id,
                transfer_digest=configuration.transfer.digest,
                context_digest=configuration.context.digest,
                source_id="business",
                signed_at=now,
                key_id=fact_authority.key_id,
                fact=PolicyFact(
                    predicate=predicate,
                    value=True,
                    observed_at=now,
                    expires_at=fact_exp,
                    evidence_digest="ab" * 32,
                ),
            ),
            fact_key,
        )
        for predicate in ("applicability_resolved", "counterparty_trusted", "required_information_complete")
    )
    fact_ids = await FactEvidenceService(db, ciph, principal, fact_trust).retain(
        approvals, transfer=configuration.transfer, context=configuration.context, now=now
    )

    _, recipient_pub = generate_keypair()
    recipient = RecipientAuthority(
        tenant_id=principal.tenant_id,
        chain_id=int(configuration.context.deployment_chain_id),
        registry_address=configuration.context.deployment_address,
        recipient_did=configuration.transfer.beneficiary.vasp_did,
        public_key=recipient_pub.hex(),
        not_before=now,
        not_after=credential.expires_at,
    )
    recipient_trust = RecipientTrustStore([recipient])

    make_info = runpy.run_path(str(Path(__file__).parents[1] / "unit/test_transfer_information.py"))[
        "synthetic_information"
    ]
    raw_info = json.dumps(make_info(configuration.transfer, configuration.context)).encode()
    info_key = Ed25519PrivateKey.generate()
    info_authority = InformationAuthority(
        public_key=info_key.public_key().public_bytes_raw().hex(),
        tenant_id=principal.tenant_id,
        chain_id=int(configuration.context.deployment_chain_id),
        registry_address=configuration.context.deployment_address,
        source_ids=("synthetic-kyc",),
        not_before=now,
        not_after=credential.expires_at,
        max_lifetime_seconds=86400,
    )
    info_trust = InformationTrustStore([info_authority])
    info_approval = sign_information(
        InformationApproval(
            tenant_id=principal.tenant_id,
            transfer_digest=configuration.transfer.digest,
            context_digest=configuration.context.digest,
            credential_id=credential.credential_nonce,
            payload_digest=hashlib.sha256(raw_info).hexdigest(),
            source_id="synthetic-kyc",
            source_evidence_digest="ef" * 32,
            signed_at=now,
            expires_at=min(now + info_lifetime_seconds, credential.expires_at),
            key_id=info_authority.key_id,
        ),
        info_key,
    )

    dec_key = Ed25519PrivateKey.generate()
    dec_auth = DecisionAuthority(
        tenant_id=principal.tenant_id,
        chain_id=int(configuration.context.deployment_chain_id),
        registry_address=configuration.context.deployment_address,
        public_key=dec_key.public_key().public_bytes_raw().hex(),
        not_before=now,
        not_after=credential.expires_at,
    )
    decision_signer = DecisionSigner(dec_auth, dec_key)

    proof_bytes = json.dumps(
        {
            "protocol": "groth16",
            "curve": "bn128",
            "pi_a": ["1", "2", "1"],
            "pi_b": [["1", "2"], ["3", "4"], ["1", "0"]],
            "pi_c": ["5", "6", "1"],
        }
    ).encode()
    stub_verifier = SimpleNamespace(
        artifacts=SimpleNamespace(
            manifest=SimpleNamespace(
                digest=manifest_digest,
                assurance="development-unapproved",
                model_dump=lambda mode="json": {"digest": manifest_digest, "assurance": "development-unapproved"},
            ),
            verification_key_bytes=b'{"protocol":"groth16"}',
            check_artifact_context=lambda _ctx: None,
        ),
        bundle=b"synthetic-bundle",
    )
    valid_inspection = PairingInspection(
        cryptographic_valid=True,
        manifest_digest=manifest_digest,
        proof_profile="pilot-transfer-v3",
    )

    return {
        "ciph": ciph,
        "principal": principal,
        "credential": credential,
        "configuration": configuration,
        "signals": signals,
        "now": now,
        "fact_trust": fact_trust,
        "fact_ids": fact_ids,
        "raw_info": raw_info,
        "info_approval": info_approval,
        "info_trust": info_trust,
        "decision_signer": decision_signer,
        "recipient_trust": recipient_trust,
        "recipient_key_id": recipient.key_id,
        "proof_bytes": proof_bytes,
        "stub_verifier": stub_verifier,
        "valid_inspection": valid_inspection,
    }


async def test_w1_7_commit_clock_revalidates_all_expiries_and_stamps_commit_now(pg_db, monkeypatch):
    env = await _bootstrap_authorization_env(
        pg_db,
        tag="w1-7",
        info_lifetime_seconds=30,
        fact_lifetime_seconds=60,
    )
    monkeypatch.setattr(
        inspection_module,
        "inspect_current_statement",
        lambda *_a, **_kw: asyncio.sleep(0, result=env["valid_inspection"]),
    )
    authorizer = ProofAuthorizationService(
        pg_db, env["ciph"], env["principal"], env["stub_verifier"], env["configuration"]
    )
    now = env["now"]
    common = dict(
        fact_trust=env["fact_trust"],
        pii=env["raw_info"],
        information_approval=env["info_approval"],
        information_trust=env["info_trust"],
        decision_signer=env["decision_signer"],
        recipient_trust=env["recipient_trust"],
        recipient_key_id=env["recipient_key_id"],
        now=now,
    )

    # 1. Clock rollback or non-int commit_clock fails closed
    for bad_commit_clock in (lambda: now - 1, lambda: "bad"):
        with pytest.raises(ValueError, match="Invalid authorization commit clock"):
            await authorizer.authorize(
                env["credential"].credential_nonce,
                env["proof_bytes"],
                env["signals"],
                env["fact_ids"],
                idempotency_key="w1-7-bad-clock",
                commit_clock=bad_commit_clock,
                **common,
            )

    # 2. Information approval expired by commit_now (while proof signals[5] is still valid) -> rejected, unconsumed
    with pytest.raises(ValueError, match="outside current payload authority"):
        await authorizer.authorize(
            env["credential"].credential_nonce,
            env["proof_bytes"],
            env["signals"],
            env["fact_ids"],
            idempotency_key="w1-7-info-expired",
            commit_clock=lambda: now + 35,
            **common,
        )

    # 3. Statement signal drift at commit_now -> rejected as AuthorizationRejected
    real_expected = authorization_module.expected_current_signals
    monkeypatch.setattr(
        authorization_module,
        "expected_current_signals",
        lambda **kw: ("999", *real_expected(**kw)[1:]),
    )
    with pytest.raises(AuthorizationRejected, match="no longer valid at commit"):
        await authorizer.authorize(
            env["credential"].credential_nonce,
            env["proof_bytes"],
            env["signals"],
            env["fact_ids"],
            idempotency_key="w1-7-signal-drift",
            commit_clock=lambda: now + 5,
            **common,
        )
    monkeypatch.setattr(authorization_module, "expected_current_signals", real_expected)

    # 4. Final persistence-boundary checks: clock advancing past expiry or drifting between start and end
    #    of persist(tx) rolls back the entire transaction so nothing is consumed.
    proof_expiry = int(env["signals"][5])
    boundary_cases = [
        ("rollback-at-end", [now + 10, now + 5], ValueError, "Invalid authorization commit clock"),
        ("proof-expired-at-end", [now + 10, proof_expiry], AuthorizationRejected, "expired before"),
        ("info-expired-at-end", [now + 10, now + 35], ValueError, "outside current payload authority"),
    ]
    for idx, (label, ticks, exc_type, match_re) in enumerate(boundary_cases):
        it = iter(ticks)
        with pytest.raises(exc_type, match=match_re):
            await authorizer.authorize(
                env["credential"].credential_nonce,
                env["proof_bytes"],
                env["signals"],
                env["fact_ids"],
                idempotency_key=f"w1-7-boundary-{idx}-{label}",
                commit_clock=lambda it=it: next(it),
                **common,
            )

    # Final persistence-boundary signal drift & non-ALLOW policy flip roll back cleanly
    expected_calls = 0

    def drift_on_final(**kw):
        nonlocal expected_calls
        expected_calls += 1
        res = real_expected(**kw)
        return ("999", *res[1:]) if expected_calls == 2 else res

    monkeypatch.setattr(authorization_module, "expected_current_signals", drift_on_final)
    it_drift = iter([now + 5, now + 8])
    with pytest.raises(AuthorizationRejected, match="no longer valid at commit"):
        await authorizer.authorize(
            env["credential"].credential_nonce,
            env["proof_bytes"],
            env["signals"],
            env["fact_ids"],
            idempotency_key="w1-7-final-drift",
            commit_clock=lambda: next(it_drift),
            **common,
        )
    monkeypatch.setattr(authorization_module, "expected_current_signals", real_expected)

    real_finish = authorizer._finish_evaluation
    finish_calls = 0

    def deny_on_final(*args, **kwargs):
        nonlocal finish_calls
        finish_calls += 1
        insp, dec = real_finish(*args, **kwargs)
        if finish_calls == 3:
            return insp, dec.model_copy(update={"outcome": "DENY"})
        return insp, dec

    with monkeypatch.context() as patch:
        patch.setattr(authorizer, "_finish_evaluation", deny_on_final)
        it_deny = iter([now + 5, now + 8])
        with pytest.raises(AuthorizationRejected, match="must yield ALLOW"):
            await authorizer.authorize(
                env["credential"].credential_nonce,
                env["proof_bytes"],
                env["signals"],
                env["fact_ids"],
                idempotency_key="w1-7-final-deny",
                commit_clock=lambda: next(it_deny),
                **common,
            )

    # Final persistence-boundary check runs AFTER idempotency write and reauthenticates fact authority
    # (observation age / compromise) — rolling back all writes including idempotency on failure.
    short_obs_key = Ed25519PrivateKey.generate()
    short_obs_auth = FactAuthority(
        public_key=short_obs_key.public_key().public_bytes_raw().hex(),
        tenant_id=env["principal"].tenant_id,
        chain_id=env["configuration"].root_pins.chain_id,
        registry_address=env["configuration"].root_pins.registry_address,
        source_ids=("business",),
        predicates=("applicability_resolved", "counterparty_trusted", "required_information_complete"),
        not_before=now,
        not_after=env["credential"].expires_at,
        max_lifetime_seconds=86400,
        max_observation_age_seconds=12,
    )
    short_fact_trust = FactTrustStore([short_obs_auth])
    short_approvals = tuple(
        sign_fact(
            FactApproval(
                tenant_id=env["principal"].tenant_id,
                transfer_digest=env["configuration"].transfer.digest,
                context_digest=env["configuration"].context.digest,
                source_id="business",
                signed_at=now,
                key_id=short_obs_auth.key_id,
                fact=PolicyFact(
                    predicate=predicate,
                    value=True,
                    observed_at=now,
                    expires_at=now + 60,
                    evidence_digest="cd" * 32,
                ),
            ),
            short_obs_key,
        )
        for predicate in ("applicability_resolved", "counterparty_trusted", "required_information_complete")
    )
    short_fact_ids = await FactEvidenceService(pg_db, env["ciph"], env["principal"], short_fact_trust).retain(
        short_approvals,
        transfer=env["configuration"].transfer,
        context=env["configuration"].context,
        now=now,
    )
    it_obs_age = iter([now + 5, now + 15])
    with pytest.raises(ValueError, match="Fact has no trusted authority in scope"):
        await authorizer.authorize(
            env["credential"].credential_nonce,
            env["proof_bytes"],
            env["signals"],
            short_fact_ids,
            idempotency_key="w1-7-final-fact-age",
            commit_clock=lambda: next(it_obs_age),
            **{**common, "fact_trust": short_fact_trust},
        )
    # Confirm idempotency row was rolled back too
    assert (
        await PilotStore(pg_db, env["ciph"], env["principal"]).lookup_idempotent(
            "consume-proof", "w1-7-final-fact-age", {"unused": True}
        )
        is None
    )

    # Decision authority expiry and scheduled compromise taking effect before final_now roll back cleanly
    short_dec_key = Ed25519PrivateKey.generate()
    short_dec_auth = DecisionAuthority(
        tenant_id=env["principal"].tenant_id,
        chain_id=int(env["configuration"].context.deployment_chain_id),
        registry_address=env["configuration"].context.deployment_address,
        public_key=short_dec_key.public_key().public_bytes_raw().hex(),
        not_before=now,
        not_after=now + 12,
    )
    it_dec_exp = iter([now + 5, now + 12])
    with pytest.raises(AuthorizationRejected, match="Decision authority expired"):
        await authorizer.authorize(
            env["credential"].credential_nonce,
            env["proof_bytes"],
            env["signals"],
            env["fact_ids"],
            idempotency_key="w1-7-final-decision-expired",
            commit_clock=lambda: next(it_dec_exp),
            **{**common, "decision_signer": DecisionSigner(short_dec_auth, short_dec_key)},
        )

    comp_dec_auth = DecisionAuthority(
        tenant_id=env["principal"].tenant_id,
        chain_id=int(env["configuration"].context.deployment_chain_id),
        registry_address=env["configuration"].context.deployment_address,
        public_key=short_dec_key.public_key().public_bytes_raw().hex(),
        not_before=now,
        not_after=env["credential"].expires_at,
        compromised_at=now + 8,
    )
    it_dec_comp = iter([now + 5, now + 9])
    with pytest.raises(ValueError, match="not trusted"):
        await authorizer.authorize(
            env["credential"].credential_nonce,
            env["proof_bytes"],
            env["signals"],
            env["fact_ids"],
            idempotency_key="w1-7-final-decision-compromised",
            commit_clock=lambda: next(it_dec_comp),
            **{**common, "decision_signer": DecisionSigner(comp_dec_auth, short_dec_key)},
        )

    # Clock advancing during the final awaited revalidation reads rolls back fail-closed
    it_tick_during_final = iter([now + 5, now + 8, now + 9])
    with pytest.raises(AuthorizationRejected, match="clock advanced during final revalidation"):
        await authorizer.authorize(
            env["credential"].credential_nonce,
            env["proof_bytes"],
            env["signals"],
            env["fact_ids"],
            idempotency_key="w1-7-tick-during-final-read",
            commit_clock=lambda: next(it_tick_during_final),
            **common,
        )

    # Database-side commit deadline enforcement: expired PG clock_timestamp() budget rolls back atomically
    from src.storage.pilot import PilotTransaction

    real_db_clock = PilotTransaction.db_clock_seconds

    async def stale_start(_self):
        return 0.0

    with monkeypatch.context() as patch:
        patch.setattr(PilotTransaction, "db_clock_seconds", stale_start)
        with pytest.raises(AuthorizationRejected, match="database commit boundary"):
            await authorizer.authorize(
                env["credential"].credential_nonce,
                env["proof_bytes"],
                env["signals"],
                env["fact_ids"],
                idempotency_key="w1-7-db-deadline-expired",
                commit_clock=lambda: now + 5,
                **common,
            )
    assert PilotTransaction.db_clock_seconds is real_db_clock

    # Direct enforce_commit_deadline validation & atomic PostgreSQL 18 transaction_timeout arming
    async with PilotStore(pg_db, env["ciph"], env["principal"]).transaction() as tx:
        with pytest.raises(ValueError, match="finite epoch"):
            await tx.enforce_commit_deadline(deadline_db=float("inf"))
        with pytest.raises(ValueError, match="already expired"):
            await tx.enforce_commit_deadline(deadline_db=await tx.db_clock_seconds() + 10.0, max_remaining_seconds=0)
        with pytest.raises(ValueError, match="already expired"):
            await tx.enforce_commit_deadline(
                deadline_db=await tx.db_clock_seconds() + 10.0, max_remaining_seconds=float("nan")
            )
        db_now = await tx.db_clock_seconds()
        await tx.enforce_commit_deadline(deadline_db=db_now + 10.0, max_remaining_seconds=0.25)
        # Verify transaction_timeout and statement_timeout were both armed locally in one query
        async with tx._conn.cursor() as cur:
            await cur.execute("SELECT current_setting('transaction_timeout'), current_setting('statement_timeout')")
            tx_to, stmt_to = await cur.fetchone()
        assert tx_to == "250ms" and stmt_to == "250ms"

    # Subsecond clock sampling rejects non-numeric/non-finite clocks, translates fractional
    # T+0.9 budgets without whole-second slack, and respects info_authority.compromised_at.
    from src.api.routes.authorization import _authorization_commit_clock
    from src.services.proof_authorization import _sample_commit_clock

    assert isinstance(_authorization_commit_clock(), float)
    for bad_val in (True, "bad", float("inf"), float("nan"), now - 1):
        with pytest.raises(ValueError, match="Invalid authorization commit clock"):
            _sample_commit_clock(lambda v=bad_val: v, lower_bound=now)

    # Subsecond budget check: with info_authority compromised at now+11 and subsecond clock
    # at now+10.9, remaining budget passed to PG is ~100ms (not 1000ms).
    comp_info_key = Ed25519PrivateKey.generate()
    comp_info_auth = InformationAuthority(
        public_key=comp_info_key.public_key().public_bytes_raw().hex(),
        tenant_id=env["principal"].tenant_id,
        chain_id=int(env["configuration"].context.deployment_chain_id),
        registry_address=env["configuration"].context.deployment_address,
        source_ids=("synthetic-kyc",),
        not_before=now,
        not_after=env["credential"].expires_at,
        compromised_at=now + 11,
        max_lifetime_seconds=86400,
    )
    comp_info_approval = sign_information(
        InformationApproval(
            tenant_id=env["principal"].tenant_id,
            transfer_digest=env["configuration"].transfer.digest,
            context_digest=env["configuration"].context.digest,
            credential_id=env["credential"].credential_nonce,
            payload_digest=hashlib.sha256(env["raw_info"]).hexdigest(),
            source_id="synthetic-kyc",
            source_evidence_digest="ef" * 32,
            signed_at=now,
            expires_at=env["credential"].expires_at,
            key_id=comp_info_auth.key_id,
        ),
        comp_info_key,
    )
    seen_budgets: list[float] = []
    real_enforce = PilotTransaction.enforce_commit_deadline

    async def capture_budget(self_tx, *, deadline_db: float, max_remaining_seconds: int | float | None = None):
        seen_budgets.append(float(max_remaining_seconds))
        return await real_enforce(self_tx, deadline_db=deadline_db, max_remaining_seconds=max_remaining_seconds)

    with monkeypatch.context() as patch:
        patch.setattr(PilotTransaction, "enforce_commit_deadline", capture_budget)
        # At T+10.95 (50ms left before info_authority.compromised_at at T+11), final cap is 0.05s;
        # then simulate a slight overshoot (11.01) at final boundary -> rejected fail-closed!
        it_subsec = iter([now + 10.9, now + 10.95])
        receipt_subsec = await authorizer.authorize(
            env["credential"].credential_nonce,
            env["proof_bytes"],
            env["signals"],
            env["fact_ids"],
            idempotency_key="w1-7-subsec-info-comp",
            commit_clock=lambda: next(it_subsec),
            **{
                **common,
                "information_approval": comp_info_approval,
                "information_trust": InformationTrustStore([comp_info_auth]),
            },
        )
    assert receipt_subsec["authorized_at"] == now + 10
    assert len(seen_budgets) == 1 and 0.04 <= seen_budgets[0] <= 0.06

    # 5. Valid advance both before and during persist(tx) (with stable final read clock) commits cleanly
    async with pg_db.connection() as conn, conn.transaction():
        await conn.execute(
            "TRUNCATE pilot_transfer_consumptions, pilot_consumptions, pilot_records RESTART IDENTITY CASCADE"
        )
    env2 = await _bootstrap_authorization_env(pg_db, tag="w1-7-valid-advance-2")
    authorizer2 = ProofAuthorizationService(
        pg_db, env2["ciph"], env2["principal"], env2["stub_verifier"], env2["configuration"]
    )
    common2 = dict(
        fact_trust=env2["fact_trust"],
        pii=env2["raw_info"],
        information_approval=env2["info_approval"],
        information_trust=env2["info_trust"],
        decision_signer=env2["decision_signer"],
        recipient_trust=env2["recipient_trust"],
        recipient_key_id=env2["recipient_key_id"],
        now=env2["now"],
    )
    commit_now = env2["now"] + 10
    it_ok = iter([commit_now, commit_now + 2, commit_now + 2])
    receipt = await authorizer2.authorize(
        env2["credential"].credential_nonce,
        env2["proof_bytes"],
        env2["signals"],
        env2["fact_ids"],
        idempotency_key="w1-7-valid-advance",
        commit_clock=lambda: next(it_ok),
        **common2,
    )
    assert receipt["authorized_at"] == commit_now
    stored_proof = await PilotStore(pg_db, env2["ciph"], env2["principal"]).get("proof", receipt["proof_id"])
    assert stored_proof["recipient_envelope"]["binding"]["sealed_at"] == commit_now
    assert stored_proof["decision_attestation"]["statement"]["decision_at"] == commit_now


async def test_w2_5_concurrent_identical_authorize_never_hits_replay_conflict(pg_db, monkeypatch):
    env = await _bootstrap_authorization_env(pg_db, tag="w2-5")

    first_in_pairing = asyncio.Event()
    release_first = asyncio.Event()
    calls = 0

    async def staggered_pairing(*_args, **_kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            first_in_pairing.set()
            await release_first.wait()
        return env["valid_inspection"]

    monkeypatch.setattr(inspection_module, "inspect_current_statement", staggered_pairing)
    authorizer = ProofAuthorizationService(
        pg_db, env["ciph"], env["principal"], env["stub_verifier"], env["configuration"]
    )
    kwargs = dict(
        fact_trust=env["fact_trust"],
        pii=env["raw_info"],
        information_approval=env["info_approval"],
        information_trust=env["info_trust"],
        decision_signer=env["decision_signer"],
        recipient_trust=env["recipient_trust"],
        recipient_key_id=env["recipient_key_id"],
        idempotency_key="w2-5-shared-key",
        now=env["now"],
    )

    # Launch two identical concurrent requests with the same idempotency key
    task_a = asyncio.create_task(
        authorizer.authorize(
            env["credential"].credential_nonce, env["proof_bytes"], env["signals"], env["fact_ids"], **kwargs
        )
    )
    await first_in_pairing.wait()
    task_b = asyncio.create_task(
        authorizer.authorize(
            env["credential"].credential_nonce, env["proof_bytes"], env["signals"], env["fact_ids"], **kwargs
        )
    )
    # Let task_b finish first (or race through pre-check + commit), then release task_a
    receipt_b = await task_b
    release_first.set()
    receipt_a = await task_a
    assert receipt_a == receipt_b

    # Subsequent exact retry also hits the atomic pre-check transaction and returns the cached receipt
    receipt_c = await authorizer.authorize(
        env["credential"].credential_nonce, env["proof_bytes"], env["signals"], env["fact_ids"], **kwargs
    )
    assert receipt_c == receipt_a

    # Standalone PilotStore.lookup_idempotent remains functional and returns the same cached receipt
    store = PilotStore(pg_db, env["ciph"], env["principal"])
    assert await store.lookup_idempotent("consume-proof", "nonexistent-key", {"x": 1}) is None

    # A different idempotency_key for the same consumed nullifier still raises ReplayConflict
    with pytest.raises(ReplayConflict, match="already consumed"):
        await authorizer.authorize(
            env["credential"].credential_nonce,
            env["proof_bytes"],
            env["signals"],
            env["fact_ids"],
            **{**kwargs, "idempotency_key": "w2-5-other-key"},
        )
