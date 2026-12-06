"""Tenant-transactional current proof inspection; never consumes authorization."""

import hashlib
from dataclasses import dataclass, fields

from src.auth.principal import Principal
from src.policy.evaluator import PolicyEvaluation, evaluate_policy, with_verified_statement_facts
from src.policy.fact_approval import FactTrustStore
from src.policy.model import PolicyTrustError, PolicyTrustStore
from src.protocol.canonical import canonical_bytes
from src.protocol.root_quorum import QuorumAttestedRoot
from src.protocol.root_snapshot import RootTrustError, RootTrustStore, SignedRootSnapshot
from src.protocol.transfer import AssetRegistry, Transfer, VerificationContext
from src.protocol.valuation_approval import SignedValuationApproval, ValuationTrustStore
from src.prover.pilot_current import inspect_current_statement
from src.prover.pilot_roots import CurrentRootPins, RootApproval
from src.prover.pilot_verifier import PairingInspection, PilotPairingVerifier, public_signals
from src.services.enrollment import load_unrevoked_enrollment
from src.services.fact_evidence import load_current_facts, load_current_facts_with_validity
from src.services.policy_activation import activation_scope, load_active_policy
from src.services.quorum_roots import QUORUM_HALT_KIND, quorum_halt_record_id, resolve_root_head
from src.storage.database import Database
from src.storage.pilot import PilotStore, PilotTransaction
from src.storage.pilot_cipher import RecordCipher


@dataclass(frozen=True, repr=False)
class CurrentStatementConfiguration:
    """Authenticated server configuration and records, never a proof request DTO."""

    transfer: Transfer
    context: VerificationContext
    registry: AssetRegistry
    policy_trust: PolicyTrustStore
    valuation_approval: SignedValuationApproval
    valuation_trust: ValuationTrustStore
    root_trust: RootTrustStore
    root_pins: CurrentRootPins
    issuance: RootApproval
    issuers: RootApproval
    sanctions: RootApproval


class ProofInspectionService:
    def __init__(
        self,
        db: Database,
        cipher: RecordCipher,
        principal: Principal,
        verifier: PilotPairingVerifier,
        configuration: CurrentStatementConfiguration,
    ):
        self._principal = Principal.model_validate(principal)
        if not isinstance(configuration, CurrentStatementConfiguration):
            raise ValueError("Expected server statement configuration")
        self._inputs = {field.name: getattr(configuration, field.name) for field in fields(configuration)}
        self._context = VerificationContext.model_validate(configuration.context)
        self._pins = CurrentRootPins.model_validate(configuration.root_pins)
        if self._context.tenant_id != self._principal.tenant_id or self._pins.tenant_id != self._principal.tenant_id:
            raise ValueError("Statement configuration tenant mismatch")
        self._store = PilotStore(db, cipher, self._principal)
        self._verifier = verifier

    async def inspect(self, credential_id: str, proof: bytes, signals: list[str], *, now: int) -> PairingInspection:
        """Read current tenant state in a short transaction, then pair outside the lock.

        Groth16 pairing runs in a subprocess without holding the tenant advisory
        lock so concurrent tenant writers are never stalled by pairing latency.
        Other trust inventories remain operator configuration; this is not an
        independent historical authority. No record or consumption is written.
        """
        self._principal.require("proof:inspect")
        self._principal.require("evidence:decrypt")
        signals = public_signals(signals)
        return await self._inspect_current(credential_id, proof, signals, now=now)

    async def _pair_statement(self, proof: bytes, signals: list[str], *, credential, now: int) -> PairingInspection:
        return await inspect_current_statement(
            self._verifier, proof, signals=signals, credential=credential, now=now, **self._inputs
        )

    async def _inspect_current(self, credential_id: str, proof: bytes, signals: list[str], *, now: int):
        async with self._store.transaction() as tx:
            credential = await self._load_current_credential(tx, credential_id, now=now)
        return await self._pair_statement(proof, signals, credential=credential, now=now)

    async def _load_current_credential(self, tx: PilotTransaction, credential_id: str, *, now: int):
        """Shared durable selection for preparation and verification under the tenant lock."""
        configured_policy = self._inputs["policy_trust"].for_transfer(
            self._inputs["transfer"], self._context, tenant_id=self._principal.tenant_id, now=now
        )
        active_policy = await load_active_policy(
            tx, activation_scope(configured_policy), now=now, evaluated_at=self._context.evaluated_at
        )
        if active_policy.digest != configured_policy.digest:
            raise PolicyTrustError("Configured policy is not the active tenant selection")
        credential = await load_unrevoked_enrollment(
            tx,
            credential_id,
            chain_id=self._pins.chain_id,
            registry_address=self._pins.registry_address,
            now=now,
        )
        for name in ("issuance", "issuers", "sanctions"):
            configured = self._inputs[name]
            if isinstance(configured, QuorumAttestedRoot):
                approval: RootApproval = QuorumAttestedRoot.model_validate(configured)
            else:
                approval = SignedRootSnapshot.model_validate(configured)
            snap = approval.snapshot
            halt_ids = [
                quorum_halt_record_id(snap.kind, snap.chain_id, snap.registry_address, issuer_did=snap.issuer_did)
            ]
            if snap.issuer_did is not None:
                # Preserve enforcement of any active pre-upgrade issuer-less issuance halt.
                halt_ids.append(quorum_halt_record_id(snap.kind, snap.chain_id, snap.registry_address))
            for hid in halt_ids:
                halt = await tx.read(QUORUM_HALT_KIND, hid)
                if halt is not None and halt.value.get("halted"):
                    raise RootTrustError("Root quorum is halted after operator disagreement")
            _record_kind, _record_id, head = await resolve_root_head(tx, approval)
            if head is None:
                raise RootTrustError("Current root is not retained in this tenant")
            if isinstance(approval, QuorumAttestedRoot):
                retained: RootApproval = QuorumAttestedRoot.model_validate_json(canonical_bytes(head.value))
            else:
                retained = SignedRootSnapshot.model_validate(head.value)
            if head.revision != snap.revision or retained != approval:
                raise RootTrustError("Retained root head differs from configured current approval")
        return credential

    async def evaluate(
        self,
        credential_id: str,
        proof: bytes,
        signals: list[str],
        fact_ids: tuple[str, ...],
        *,
        fact_trust: FactTrustStore,
        now: int,
    ) -> tuple[PairingInspection, PolicyEvaluation | None]:
        """Read-only policy report using server-selected fact trust; never consume.

        A failed cryptographic check yields no policy decision. Fact trust is
        server configuration, not accepted from a public evaluation request.
        Groth16 pairing runs outside the tenant advisory lock.
        """
        for role in ("proof:inspect", "policy:read", "evidence:decrypt"):
            self._principal.require(role)
        signals = public_signals(signals)
        return await self._evaluate_outside_lock(
            credential_id, proof, signals, fact_ids, fact_trust=fact_trust, now=now
        )

    async def _evaluate_outside_lock(
        self,
        credential_id: str,
        proof: bytes,
        signals: list[str],
        fact_ids: tuple[str, ...],
        *,
        fact_trust: FactTrustStore,
        now: int,
    ) -> tuple[PairingInspection, PolicyEvaluation | None]:
        # Snapshot read inside a short transaction; Groth16 pairing runs outside the lock.
        async with self._store.transaction() as tx:
            external = await load_current_facts(
                tx,
                fact_trust,
                fact_ids,
                transfer=self._inputs["transfer"],
                context=self._context,
                now=now,
            )
            credential = await self._load_current_credential(tx, credential_id, now=now)
        inspection = await self._pair_statement(proof, signals, credential=credential, now=now)
        return self._finish_evaluation(external, inspection, proof, signals, now=now)

    async def _revalidate_evaluation_state_with_validity(
        self,
        tx: PilotTransaction,
        credential_id: str,
        fact_ids: tuple[str, ...],
        *,
        fact_trust: FactTrustStore,
        now: int,
    ) -> tuple:
        """Recheck retained facts, active policy, credential, and roots inside a commit tx with fact cutoff."""
        external, facts_valid_until = await load_current_facts_with_validity(
            tx,
            fact_trust,
            fact_ids,
            transfer=self._inputs["transfer"],
            context=self._context,
            now=now,
        )
        credential = await self._load_current_credential(tx, credential_id, now=now)
        return external, facts_valid_until, credential

    async def _revalidate_evaluation_state(
        self,
        tx: PilotTransaction,
        credential_id: str,
        fact_ids: tuple[str, ...],
        *,
        fact_trust: FactTrustStore,
        now: int,
    ) -> tuple:
        """Recheck retained facts, active policy, credential, and roots inside a commit tx."""
        external, _, credential = await self._revalidate_evaluation_state_with_validity(
            tx, credential_id, fact_ids, fact_trust=fact_trust, now=now
        )
        return external, credential

    def _finish_evaluation(
        self,
        external,
        inspection: PairingInspection,
        proof: bytes,
        signals: list[str],
        *,
        now: int,
    ) -> tuple[PairingInspection, PolicyEvaluation | None]:
        if not inspection.cryptographic_valid:
            return inspection, None
        facts = with_verified_statement_facts(
            external,
            proof_digest=hashlib.sha256(proof).hexdigest(),
            expires_at=int(signals[5]),
            observed_at=now,
        )
        policy = self._inputs["policy_trust"].for_transfer(
            self._inputs["transfer"],
            self._context,
            tenant_id=self._principal.tenant_id,
            now=now,
        )
        return inspection, evaluate_policy(policy, self._inputs["transfer"], self._context, facts, now=now)
