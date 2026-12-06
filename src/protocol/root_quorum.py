"""N-of-M multi-operator threshold attestation and disagreement detection for root snapshots."""

from __future__ import annotations

from typing import Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import Field, model_validator

from src.protocol.root_snapshot import RootAuthority, RootKind, RootSnapshot, RootTrustError, root_key_id, root_scope_id
from src.protocol.transfer import Address, Epoch, Hex32, OpaqueId, Record


class QuorumError(RootTrustError):
    """Multi-operator root quorum or staleness gate failed."""


class QuorumDisagreementError(QuorumError):
    """Operators attested conflicting roots for the same kind and revision."""

    def __init__(
        self,
        message: str,
        *,
        conflicting_roots: tuple[str, ...],
        conflicting_digests: tuple[str, ...] = (),
        revision: int | None = None,
    ):
        super().__init__(message)
        self.conflicting_roots = conflicting_roots
        self.conflicting_digests = conflicting_digests
        self.revision = revision


class OperatorRootAttestation(Record):
    """One operator's Ed25519 signature over a root snapshot.

    ``signed_at`` is not covered by the signature. Verifiers treat it as informational only
    and never use it for authority-validity or freshness decisions.
    """

    key_id: Hex32
    signature: str = Field(pattern=r"^[0-9a-f]{128}$", min_length=128, max_length=128)
    signed_at: Epoch


class RootQuorumPolicy(Record):
    """Operator-configured N-of-M threshold and freshness SLA for a root kind."""

    tenant_id: OpaqueId
    chain_id: int = Field(ge=1, le=2**53 - 1)
    registry_address: Address
    kind: RootKind
    threshold: int = Field(strict=True, ge=1, le=16)
    max_staleness_seconds: int = Field(strict=True, ge=1, le=86400)
    authorities: tuple[RootAuthority, ...] = Field(min_length=1, max_length=16)

    @model_validator(mode="after")
    def coherent_quorum(self):
        if self.threshold > len(self.authorities):
            raise ValueError("Quorum threshold cannot exceed configured operator count")
        if self.threshold * 2 <= len(self.authorities):
            raise ValueError("Quorum threshold must be a strict majority of configured operators")
        if len({a.key_id for a in self.authorities}) != len(self.authorities):
            raise ValueError("Duplicate operator key in quorum policy")
        for auth in self.authorities:
            if (
                auth.tenant_id != self.tenant_id
                or auth.chain_id != self.chain_id
                or auth.registry_address != self.registry_address
                or self.kind not in auth.kinds
            ):
                raise ValueError("Operator authority scope does not match quorum policy")
        return self


class QuorumAttestedRoot(Record):
    schema_version: Literal["clearproof-root-quorum-v1"] = "clearproof-root-quorum-v1"
    snapshot: RootSnapshot
    attestations: tuple[OperatorRootAttestation, ...] = Field(min_length=1, max_length=64)


def sign_operator_attestation(
    snapshot: RootSnapshot,
    signing_key: Ed25519PrivateKey,
    *,
    signed_at: int,
) -> OperatorRootAttestation:
    snapshot = RootSnapshot.model_validate(snapshot)
    key_id = root_key_id(signing_key.public_key().public_bytes_raw())
    sig = signing_key.sign(snapshot.signing_bytes()).hex()
    return OperatorRootAttestation(key_id=key_id, signature=sig, signed_at=signed_at)


def verify_root_quorum_with_validity(
    bundle: QuorumAttestedRoot,
    policy: RootQuorumPolicy,
    *,
    now: int,
    verified_at: int | None = None,
) -> tuple[RootSnapshot, int]:
    """Verify N-of-M signatures and return ``(snapshot, exclusive_valid_until)``.

    ``exclusive_valid_until`` is the earliest epoch at which the snapshot expires,
    exceeds ``max_staleness_seconds``, or loses quorum due to signer expiry/compromise.
    """
    bundle = QuorumAttestedRoot.model_validate(bundle)
    policy = RootQuorumPolicy.model_validate(policy)
    if type(now) is not int or now < 0:
        raise QuorumError("Invalid quorum verification clock")
    review_at = now if verified_at is None else verified_at
    if type(review_at) is not int or review_at < now:
        raise QuorumError("Invalid quorum review clock")

    snap = bundle.snapshot
    if (
        snap.tenant_id != policy.tenant_id
        or snap.chain_id != policy.chain_id
        or snap.registry_address != policy.registry_address
        or snap.kind != policy.kind
    ):
        raise QuorumError("Root snapshot scope does not match quorum policy")

    if not snap.issued_at <= now < snap.expires_at or now - snap.issued_at > policy.max_staleness_seconds:
        raise QuorumError("Root snapshot is stale, expired, or future-dated")

    auth_by_key = {a.key_id: a for a in policy.authorities}
    seen_keys: set[str] = set()
    signer_cutoffs: list[int] = []
    signing_bytes = snap.signing_bytes()

    for att in bundle.attestations:
        if att.key_id in seen_keys:
            raise QuorumError("Duplicate operator attestation in quorum bundle")
        seen_keys.add(att.key_id)
        auth = auth_by_key.get(att.key_id)
        if auth is None:
            continue
        # ``signed_at`` is outside the Ed25519 signature (anyone can rewrite it), so it is
        # informational only. Authority validity is judged against the signed snapshot's
        # ``issued_at`` and the verifier/review clocks.
        if (
            not (auth.not_before <= snap.issued_at and now < auth.not_after)
            or (auth.compromised_at is not None and auth.compromised_at <= review_at)
            or (snap.kind == "issuance-root" and snap.issuer_did not in auth.issuer_dids)
        ):
            continue
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(auth.public_key)).verify(
                bytes.fromhex(att.signature), signing_bytes
            )
            cutoff = auth.not_after if auth.compromised_at is None else min(auth.not_after, auth.compromised_at)
            signer_cutoffs.append(cutoff)
        except InvalidSignature:
            continue

    if len(signer_cutoffs) < policy.threshold:
        raise QuorumError(f"Insufficient valid operator attestations ({len(signer_cutoffs)} < {policy.threshold})")
    quorum_loss_at = sorted(signer_cutoffs, reverse=True)[policy.threshold - 1]
    valid_until = min(snap.expires_at, snap.issued_at + policy.max_staleness_seconds + 1, quorum_loss_at)
    return snap, valid_until


def verify_root_quorum(
    bundle: QuorumAttestedRoot,
    policy: RootQuorumPolicy,
    *,
    now: int,
    verified_at: int | None = None,
) -> RootSnapshot:
    """Verify N-of-M independent operator signatures and fail-closed staleness bounds."""
    snapshot, _ = verify_root_quorum_with_validity(bundle, policy, now=now, verified_at=verified_at)
    return snapshot


def reconcile_quorum_candidates(
    bundles: list[QuorumAttestedRoot],
    policy: RootQuorumPolicy,
    *,
    now: int,
) -> RootSnapshot:
    """Detect conflicting operator roots (fail-closed halt) or return the consensus snapshot."""
    if not bundles:
        raise QuorumError("At least one quorum candidate bundle is required")
    policy = RootQuorumPolicy.model_validate(policy)
    snapshots_by_digest: dict[str, RootSnapshot] = {}
    slots: set[tuple[str, int]] = set()
    for bundle in bundles:
        verified = verify_root_quorum(bundle, policy, now=now)
        slots.add((root_scope_id(verified), verified.revision))
        snapshots_by_digest[verified.digest] = verified
    if len(slots) > 1:
        raise QuorumError("Quorum candidate batch must target a single root scope and revision")
    if len(snapshots_by_digest) > 1:
        _, slot_revision = next(iter(slots))
        raise QuorumDisagreementError(
            "Multi-operator root disagreement detected; halting publication",
            conflicting_roots=tuple(sorted({snap.root for snap in snapshots_by_digest.values()})),
            conflicting_digests=tuple(sorted(snapshots_by_digest)),
            revision=slot_revision,
        )
    return next(iter(snapshots_by_digest.values()))
