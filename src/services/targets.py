"""Operator-provisioned inspection, authorization, and proving target descriptors.

These descriptors live in the service layer so services (such as
``TransferSessionService`` and ``ProofJobService``) can construct and consume
them without importing HTTP route modules or forming circular dependencies.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from src.policy.fact_approval import FactTrustStore
from src.protocol.canonical import record_digest
from src.protocol.decision_attestation import DecisionSigner
from src.protocol.information_approval import InformationTrustStore
from src.prover.generated_signals import PROOF_LIFETIME_SECONDS
from src.prover.pilot_native_prover import PilotNativeProver
from src.prover.pilot_prover import PilotProver
from src.prover.pilot_verifier import PilotPairingVerifier
from src.registry.pilot_sanctions import PilotSanctionsTree
from src.sar.pilot_envelope import RecipientTrustStore
from src.services.authorization_input import SealedAuthorizationInformation
from src.services.proof_inspection import CurrentStatementConfiguration


@dataclass(frozen=True, repr=False)
class InspectionTarget:
    """Provision in app.state.pilot_inspection_targets[(tenant_id, target_id)].

    Only the operator can install targets. Request bodies cannot select artifact
    paths, runtime executables, source keys, roots, policy pins or verifier clocks.
    """

    configuration: CurrentStatementConfiguration
    verifier: PilotPairingVerifier
    fact_trust: FactTrustStore | None = None


@dataclass(frozen=True, repr=False, kw_only=True)
class AuthorizationTarget(InspectionTarget):
    """Operator-only app.state.pilot_authorization_targets[(tenant, target_id)]."""

    information: SealedAuthorizationInformation
    information_trust: InformationTrustStore
    decision_signer: DecisionSigner
    recipient_trust: RecipientTrustStore
    recipient_key_id: str


@dataclass(frozen=True, repr=False)
class ProvingTarget:
    """Installed by an operator in both API and worker, never from an upload.

    Trust is revalidated at each use; the retained digest prevents a target ID
    from silently selecting a different transfer, context, approval or runtime.
    """

    configuration: CurrentStatementConfiguration
    prover: PilotProver | PilotNativeProver
    sanctions: PilotSanctionsTree

    @property
    def digest(self):
        cfg = self.configuration
        return record_digest(
            "clearproof/proving-target/v1",
            {
                "records": {
                    name: getattr(cfg, name).model_dump(mode="json")
                    for name in (
                        "transfer",
                        "context",
                        "valuation_approval",
                        "root_pins",
                        "issuance",
                        "issuers",
                        "sanctions",
                    )
                },
                "registry_digest": cfg.registry.digest,
                "sanctions_source_digest": self.sanctions.source_digest,
                "manifest_digest": self.prover.verifier.artifacts.manifest.digest,
                "runtime_digest": getattr(
                    self.prover, "runtime_digest", hashlib.sha256(self.prover.verifier.bundle).hexdigest()
                ),
            },
        )

    @property
    def deadline(self):
        cfg = self.configuration
        return min(
            cfg.context.evaluated_at + PROOF_LIFETIME_SECONDS,
            cfg.transfer.expires_at,
            *(getattr(cfg, name).snapshot.expires_at for name in ("issuance", "issuers", "sanctions")),
        )
