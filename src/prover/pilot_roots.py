"""Independent current root checks for the pilot proof profile; no consumption."""

from dataclasses import dataclass

from pydantic import Field, model_validator

from src.protocol.discovery_profile import parse_target
from src.protocol.root_quorum import (
    QuorumAttestedRoot,
    RootQuorumPolicy,
    verify_root_quorum,
    verify_root_quorum_with_validity,
)
from src.protocol.root_snapshot import RootSnapshot, RootTrustError, RootTrustStore, SignedRootSnapshot
from src.protocol.transfer import Address, Hex32, OpaqueId, Record, VerificationContext
from src.prover.pilot_compliance import PROFILE
from src.registry.pilot_tree import ROOT_TREE_DEPTHS

RootApproval = SignedRootSnapshot | QuorumAttestedRoot


class CurrentRootPins(Record):
    """Operator/current-state configuration. Never accept these pins from a proof request."""

    tenant_id: OpaqueId
    chain_id: int = Field(ge=1, le=2**53 - 1)
    registry_address: Address
    issuer_did: str = Field(max_length=512)
    issuance_digest: Hex32
    issuer_digest: Hex32
    sanctions_digest: Hex32

    @model_validator(mode="after")
    def scope(self):
        if int(self.registry_address, 16) == 0 or parse_target(self.issuer_did).did != self.issuer_did:
            raise ValueError("Invalid current root scope")
        return self


@dataclass(frozen=True)
class VerifiedPilotRoots:
    issuance: RootSnapshot
    issuers: RootSnapshot
    sanctions: RootSnapshot
    checked_at: int
    valid_until: int


def verify_pilot_roots(
    *,
    trust: RootTrustStore,
    pins: CurrentRootPins,
    context: VerificationContext,
    issuance: RootApproval,
    issuers: RootApproval,
    sanctions: RootApproval,
    now: int,
) -> VerifiedPilotRoots:
    """Verify exact current heads at both proof evaluation and verifier time.

    A valid signature does not make a head current. Pins must be read from a
    separately trusted source, consistently with the eventual consumption
    transaction. This function checks neither revocation nor holder membership.
    """
    pins = CurrentRootPins.model_validate(pins)
    context = VerificationContext.model_validate(context)
    if (
        type(now) is not int
        or not context.evaluated_at <= now <= 2**53 - 1
        or context.proof_profile != PROFILE
        or (context.tenant_id, context.deployment_chain_id, context.deployment_address)
        != (pins.tenant_id, str(pins.chain_id), pins.registry_address)
        or (context.issuance_snapshot_digest, context.issuer_snapshot_digest, context.sanctions_snapshot_digest)
        != (pins.issuance_digest, pins.issuer_digest, pins.sanctions_digest)
    ):
        raise RootTrustError("Root pins do not match the pilot verification context")
    verified = []
    cutoffs = []
    for approval, kind, expected in (
        (issuance, "issuance-root", pins.issuance_digest),
        (issuers, "issuer-root", pins.issuer_digest),
        (sanctions, "sanctions-root", pins.sanctions_digest),
    ):
        if isinstance(approval, QuorumAttestedRoot):
            policy = trust.quorum_policy_for(
                tenant_id=pins.tenant_id,
                chain_id=pins.chain_id,
                registry_address=pins.registry_address,
                kind=kind,
            )
            if policy is None:
                raise RootTrustError("Missing root quorum policy for quorum-attested root")
            validated_policy = RootQuorumPolicy.model_validate(policy)
            snapshot, root_valid_until = verify_root_quorum_with_validity(approval, validated_policy, now=now)
            verify_root_quorum(approval, validated_policy, now=context.evaluated_at)
            if snapshot.digest != expected:
                raise RootTrustError("Root approval does not match the trusted current context")
        else:
            snapshot = trust.verify_current(
                approval,
                now=now,
                expected_digest=expected,
                tenant_id=pins.tenant_id,
                chain_id=pins.chain_id,
                registry_address=pins.registry_address,
                kind=kind,
            )
            trust.verify_historical(approval, evaluated_at=context.evaluated_at)
            root_valid_until = trust.current_valid_until(approval, now=now)
        if snapshot.tree_depth != ROOT_TREE_DEPTHS[kind] or (
            kind == "issuance-root" and snapshot.issuer_did != pins.issuer_did
        ):
            raise RootTrustError("Root does not match the pilot tree or credential issuer")
        verified.append(snapshot)
        cutoffs.append(root_valid_until)
    return VerifiedPilotRoots(*verified, checked_at=now, valid_until=min(cutoffs))
