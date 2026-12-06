"""Atomic local pilot authorization; no payment or counterparty delivery."""

import base64
import hashlib
import math
import time
from collections.abc import Callable

from src.policy.fact_approval import FactTrustStore
from src.protocol.canonical import record_digest
from src.protocol.decision_attestation import DecisionSigner, DecisionTrustStore
from src.protocol.information_approval import InformationTrustStore, SignedInformationApproval
from src.protocol.transfer_information import validate_transfer_information
from src.prover.pilot_current import expected_current_signals
from src.prover.pilot_roots import verify_pilot_roots
from src.prover.pilot_verifier import PilotProof, public_signals
from src.sar.pilot_envelope import MAX_PAYLOAD_BYTES, RecipientTrustStore, seal_pilot_envelope
from src.services.authorization_evidence import retain_authorization_evidence
from src.services.proof_inspection import ProofInspectionService
from src.storage.pilot import ReplayConflict


class AuthorizationRejected(ValueError):
    """Current verified evidence did not yield ALLOW; nothing was retained."""


def _sample_commit_clock(clock: Callable[[], int | float], *, lower_bound: int) -> tuple[int, float]:
    """Read an integer or subsecond float epoch clock and return ``(floor_epoch_int, exact_float)``."""
    raw = clock()
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValueError("Invalid authorization commit clock")
    exact = float(raw)
    if not math.isfinite(exact):
        raise ValueError("Invalid authorization commit clock")
    floored = int(math.floor(exact))
    if not lower_bound <= floored < 2**53:
        raise ValueError("Invalid authorization commit clock")
    return floored, exact


class ProofAuthorizationService(ProofInspectionService):
    async def authorize(
        self,
        credential_id: str,
        proof: bytes,
        signals: list[str],
        fact_ids: tuple[str, ...],
        *,
        fact_trust: FactTrustStore,
        pii: bytes,
        information_approval: SignedInformationApproval,
        information_trust: InformationTrustStore,
        decision_signer: DecisionSigner,
        recipient_trust: RecipientTrustStore,
        recipient_key_id: str,
        idempotency_key: str,
        now: int,
        commit_clock: Callable[[], int | float] | None = None,
    ) -> dict:
        """Consume once after current inspection and ALLOW in the same transaction.

        An exact retry returns the original historical receipt, including after
        expiry or trust changes. It does not reauthorize or execute a transfer.
        Trust and transfer configuration must be supplied by the authenticated
        server. This is not an HTTP request interface or an offline certificate.
        """
        for role in ("proof:consume", "proof:generate", "proof:inspect", "policy:read", "evidence:decrypt"):
            self._principal.require(role)
        if type(now) is not int or not 0 <= now < 2**53:
            raise ValueError("Invalid authorization clock")
        started_monotonic = time.monotonic()
        effective_commit_clock: Callable[[], int | float] = (
            commit_clock
            if commit_clock is not None
            else (lambda: float(now) + max(0.0, time.monotonic() - started_monotonic))
        )
        if type(pii) is not bytes or not 1 <= len(pii) <= MAX_PAYLOAD_BYTES:
            raise ValueError("Expected 1–32768 payload bytes")
        validate_transfer_information(pii, self._inputs["transfer"], self._context)
        information_approval = SignedInformationApproval.model_validate(information_approval)
        PilotProof.parse(proof)
        signals = public_signals(signals)
        fact_ids = tuple(fact_ids)
        if len(fact_ids) > 64 or len(set(fact_ids)) != len(fact_ids):
            raise ValueError("Expected at most 64 distinct fact references")
        fact_ids = tuple(sorted(fact_ids))
        request = {
            "credential_id": credential_id,
            "proof_digest": hashlib.sha256(proof).hexdigest(),
            "signals": list(signals),
            "fact_ids": list(fact_ids),
            "transfer_digest": self._context.transfer_digest,
            "context_digest": self._context.digest,
            "recipient_key_id": recipient_key_id,
            "information_signature_digest": hashlib.sha256(bytes.fromhex(information_approval.signature)).hexdigest(),
        }
        nullifier = format(int(signals[3]), "064x")

        idempotent_request = {
            **request,
            "payload_digest": hashlib.sha256(pii).hexdigest(),
            "information_approval": information_approval.model_dump(mode="json"),
        }
        # Pre-check idempotency and consumption atomically in one transaction before
        # running slow pairing outside the tenant advisory lock.
        async with self._store.transaction() as tx:
            cached = await self._store.lookup_idempotent_on_tx(tx, "consume-proof", idempotency_key, idempotent_request)
            if cached is not None:
                return cached
            if await tx.is_consumed(nullifier):
                raise ReplayConflict("Authorization is already consumed")
            if await tx.is_transfer_authorized(self._context.transfer_digest):
                raise ReplayConflict("Transfer is already authorized")
        information_trust.verify(
            information_approval, pii, self._inputs["transfer"], self._context, credential_id=credential_id, now=now
        )
        inspection, pre_decision = await self._evaluate_outside_lock(
            credential_id, proof, signals, fact_ids, fact_trust=fact_trust, now=now
        )
        if not inspection.cryptographic_valid or pre_decision is None or pre_decision.outcome != "ALLOW":
            raise AuthorizationRejected("Current proof and policy must yield ALLOW")

        commit_state: dict[str, object] = {}

        async def persist(tx):
            # ``now`` was captured before pairing and the tenant-lock wait. Re-read the
            # live clock at commit (and again after all writes, including the idempotency
            # insert) so proof, approval, root, valuation, fact, policy, recipient, and
            # decision-authority validity are enforced through transaction commit.
            # Sample PostgreSQL's live clock BEFORE the paired subsecond application clock so
            # any network round-trip lag strictly tightens (never relaxes) the translated DB deadline.
            tx_start_db = await tx.db_clock_seconds()
            anchor_mono = time.monotonic()
            commit_now, commit_now_float = _sample_commit_clock(effective_commit_clock, lower_bound=now)
            if commit_now >= int(signals[5]):
                raise AuthorizationRejected("Proof expired before the authorization committed")
            commit_state["commit_now"] = commit_now
            commit_state["commit_now_float"] = commit_now_float
            commit_state["anchor_mono"] = anchor_mono
            commit_state["tx_start_db"] = tx_start_db
            if await tx.is_consumed(nullifier):
                raise ReplayConflict("Authorization is already consumed")
            if await tx.is_transfer_authorized(self._context.transfer_digest):
                raise ReplayConflict("Transfer is already authorized")
            information_trust.verify(
                information_approval,
                pii,
                self._inputs["transfer"],
                self._context,
                credential_id=credential_id,
                now=commit_now,
            )
            external, facts_valid_until, credential = await self._revalidate_evaluation_state_with_validity(
                tx, credential_id, fact_ids, fact_trust=fact_trust, now=commit_now
            )
            expected = expected_current_signals(
                artifacts=self._verifier.artifacts,
                credential=credential,
                signals=signals,
                now=commit_now,
                **self._inputs,
            )
            if expected != signals:
                raise AuthorizationRejected("Current proof statement is no longer valid at commit")
            checked, decision = self._finish_evaluation(external, inspection, proof, signals, now=commit_now)
            if decision is None or decision.outcome != "ALLOW":
                raise AuthorizationRejected("Current proof and policy must yield ALLOW")
            policy = self._inputs["policy_trust"].for_transfer(
                self._inputs["transfer"], self._context, tenant_id=self._principal.tenant_id, now=commit_now
            )
            evidence_id = await retain_authorization_evidence(
                tx,
                inputs=self._inputs,
                verifier=self._verifier,
                credential_id=credential_id,
                fact_ids=fact_ids,
                policy=policy,
                now=commit_now,
            )
            recipient_authority = recipient_trust.select(
                recipient_key_id, self._inputs["transfer"], self._context, now=commit_now
            )
            envelope = seal_pilot_envelope(
                pii,
                recipient_trust,
                recipient_key_id,
                self._inputs["transfer"],
                self._context,
                proof_digest=request["proof_digest"],
                now=commit_now,
            )
            valuation_valid_until = self._inputs["valuation_trust"].current_valid_until(
                self._inputs["valuation_approval"],
                self._inputs["transfer"],
                self._inputs["registry"],
                tenant_id=self._principal.tenant_id,
                now=commit_now,
            )
            roots_valid_until = verify_pilot_roots(
                trust=self._inputs["root_trust"],
                pins=self._pins,
                context=self._context,
                issuance=self._inputs["issuance"],
                issuers=self._inputs["issuers"],
                sanctions=self._inputs["sanctions"],
                now=commit_now,
            ).valid_until
            deadlines = [
                int(signals[5]),
                information_approval.approval.expires_at,
                decision_signer.authority.not_after,
                credential.expires_at,
                self._inputs["transfer"].expires_at,
                self._inputs["transfer"].created_at + self._context.max_transfer_age_seconds + 1,
                recipient_authority.not_after,
                policy.effective_until,
                *(source.valid_until for source in policy.sources),
                valuation_valid_until,
                facts_valid_until,
                roots_valid_until,
            ]
            if decision_signer.authority.compromised_at is not None:
                deadlines.append(decision_signer.authority.compromised_at)
            info_authority = information_trust._keys[information_approval.approval.key_id]
            if info_authority.compromised_at is not None:
                deadlines.append(info_authority.compromised_at)
            deadline_epoch = min(deadlines)
            commit_state["deadline_epoch"] = deadline_epoch
            commit_state["deadline_db"] = commit_state["tx_start_db"] + (float(deadline_epoch) - commit_now_float)
            envelope_digest = record_digest("clearproof/pilot-envelope/v1", envelope)
            proof_id = record_digest("clearproof/authorized-proof/v1", {**request, "envelope_digest": envelope_digest})
            receipt = {
                "schema_version": "clearproof-local-authorization-v1",
                "tenant_id": self._principal.tenant_id,
                "actor_id": self._principal.actor_id,
                "proof_id": proof_id,
                "transfer_digest": self._context.transfer_digest,
                "context_digest": self._context.digest,
                "policy_digest": decision.policy_digest,
                "manifest_digest": checked.manifest_digest,
                "proof_profile": checked.proof_profile,
                "nullifier": nullifier,
                "authorized_at": commit_now,
                "expires_at": int(signals[5]),
                "outcome": "ALLOW",
                "execution": "not-requested",
                "envelope_digest": envelope_digest,
                "recipient_key_id": recipient_key_id,
                "information_signature_digest": request["information_signature_digest"],
                "evidence_id": evidence_id,
            }
            receipt_id = record_digest("clearproof/local-authorization/v1", receipt)
            attested_decision = decision_signer.sign(receipt, self._context)
            commit_state["receipt"] = receipt
            commit_state["attested_decision"] = attested_decision
            await tx.put(
                "proof",
                proof_id,
                {
                    "schema_version": "clearproof-retained-proof-v1",
                    **request,
                    "proof_base64": base64.b64encode(proof).decode("ascii"),
                    "context": self._context.model_dump(mode="json"),
                    "transfer": self._inputs["transfer"].model_dump(mode="json"),
                    "policy_evaluation": decision.model_dump(mode="json"),
                    "recipient_envelope": envelope,
                    "information_approval": information_approval.model_dump(mode="json"),
                    "decision_attestation": attested_decision.model_dump(mode="json"),
                },
            )
            await tx.put("receipt", receipt_id, receipt)
            await tx.consume(nullifier, proof_id, transfer_digest=self._context.transfer_digest)
            await tx.append_worm_audit(
                event_type="authorization_consumed",
                transfer_ref=receipt_id,
                occurred_at=commit_now,
                metadata={
                    "policy_digest": decision.policy_digest,
                    "outcome": "ALLOW",
                    "recipient_key_id": recipient_key_id,
                },
            )
            return {"receipt_id": receipt_id, **receipt}

        async def verify_final_deadline(tx):
            # Final persistence-boundary check executed AFTER the idempotency insert
            # and immediately before PostgreSQL commits, including full fact-authority
            # observation-age/compromise and decision-authority cutoffs.
            commit_now = commit_state["commit_now"]
            committed_receipt = commit_state["receipt"]
            committed_decision = commit_state["attested_decision"]
            final_now, final_now_float = _sample_commit_clock(effective_commit_clock, lower_bound=commit_now)
            if final_now >= int(signals[5]):
                raise AuthorizationRejected("Proof expired before the authorization committed")
            decision_authority = decision_signer.authority
            if final_now >= decision_authority.not_after:
                raise AuthorizationRejected("Decision authority expired before the authorization committed")
            DecisionTrustStore([decision_authority]).verify(
                committed_decision, committed_receipt, self._context, verified_at=final_now
            )
            if final_now > commit_now:
                information_trust.verify(
                    information_approval,
                    pii,
                    self._inputs["transfer"],
                    self._context,
                    credential_id=credential_id,
                    now=final_now,
                )
                final_external, final_credential = await self._revalidate_evaluation_state(
                    tx, credential_id, fact_ids, fact_trust=fact_trust, now=final_now
                )
                expected_final = expected_current_signals(
                    artifacts=self._verifier.artifacts,
                    credential=final_credential,
                    signals=signals,
                    now=final_now,
                    **self._inputs,
                )
                if expected_final != signals:
                    raise AuthorizationRejected("Current proof statement is no longer valid at commit")
                _, final_decision = self._finish_evaluation(final_external, inspection, proof, signals, now=final_now)
                if final_decision is None or final_decision.outcome != "ALLOW":
                    raise AuthorizationRejected("Current proof and policy must yield ALLOW")
                recipient_trust.select(recipient_key_id, self._inputs["transfer"], self._context, now=final_now)
                # No awaits remain after this check; fail closed if the clock ticked
                # during the final awaited revalidation reads before PostgreSQL commits.
                post_read_now, post_read_float = _sample_commit_clock(effective_commit_clock, lower_bound=final_now)
                if post_read_now != final_now:
                    raise AuthorizationRejected("Authorization clock advanced during final revalidation")
                final_now_float = post_read_float
            # Database-side commit boundary: translate any synthetic clock jump beyond real elapsed
            # monotonic time into the conservative DB-clock deadline, then atomically evaluate
            # deadline_db - clock_timestamp() inside PostgreSQL (automatically charging round-trip
            # latency) and arm transaction-local transaction_timeout + statement_timeout.
            final_mono = time.monotonic()
            synthetic_jump = max(
                0.0,
                (final_now_float - commit_state["commit_now_float"])
                - max(0.0, final_mono - commit_state["anchor_mono"]),
            )
            effective_deadline_db = commit_state["deadline_db"] - synthetic_jump
            try:
                await tx.enforce_commit_deadline(deadline_db=effective_deadline_db)
            except (TimeoutError, ValueError):
                raise AuthorizationRejected("Proof or authority deadline expired at database commit boundary") from None

        # Payload fingerprints stay inside the encrypted idempotency request digest;
        # public identifiers bind randomized ciphertext, never a guessable PII hash.
        return await self._store.run_idempotent(
            "consume-proof",
            idempotency_key,
            idempotent_request,
            persist,
            after_idempotency=verify_final_deadline,
        )
