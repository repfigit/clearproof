"""N-of-M multi-operator root quorum publication with disagreement halt and transactional WORM audit."""

from __future__ import annotations

from typing import Any

from pydantic import Field

from src.auth.principal import Principal
from src.protocol.canonical import record_digest
from src.protocol.root_quorum import (
    QuorumAttestedRoot,
    QuorumDisagreementError,
    QuorumError,
    RootQuorumPolicy,
    reconcile_quorum_candidates,
)
from src.protocol.root_snapshot import RootSnapshot, root_scope_id
from src.protocol.transfer import OpaqueId, Record
from src.storage.database import Database
from src.storage.pilot import PilotStore, RecordConflict
from src.storage.pilot_cipher import RecordCipher

QUORUM_HEAD_KIND = "root-quorum"
QUORUM_HALT_KIND = "root-quorum-halt"


def quorum_halt_record_id(kind: str, chain_id: int, registry_address: str) -> str:
    """Canonical 64-hex storage key for a tenant's quorum disagreement halt flag."""
    return record_digest(
        "clearproof/root-quorum-halt/v1",
        {"kind": kind, "chain_id": chain_id, "registry_address": registry_address.lower()},
    )


def quorum_head_record_id(snapshot: RootSnapshot) -> str:
    """Canonical 64-hex storage key for a quorum-attested root, isolated from SignedRootSnapshot heads."""
    return record_digest(
        "clearproof/root-quorum-head/v1",
        {"kind": snapshot.kind, "scope": root_scope_id(snapshot)},
    )


class QuorumPublishRequest(Record):
    candidates: tuple[QuorumAttestedRoot, ...] = Field(min_length=1, max_length=16)
    idempotency_key: OpaqueId


class QuorumRootService:
    """Publishes multi-operator quorum-attested roots with durable fail-closed disagreement halts."""

    def __init__(
        self,
        db: Database,
        cipher: RecordCipher,
        principal: Principal,
        policy: RootQuorumPolicy,
    ):
        self._principal = Principal.model_validate(principal)
        self._policy = RootQuorumPolicy.model_validate(policy)
        if self._policy.tenant_id != self._principal.tenant_id:
            raise QuorumError("Quorum policy tenant differs from authenticated principal")
        self._store = PilotStore(db, cipher, self._principal)

    def _halt_id(self) -> str:
        return quorum_halt_record_id(self._policy.kind, self._policy.chain_id, self._policy.registry_address)

    async def clear_halt(self, *, now: int, reason: str = "admin_cleared") -> dict[str, Any]:
        """Clear a durable quorum disagreement halt after operator investigation."""
        self._principal.require("tenant:admin")
        self._principal.require("evidence:decrypt")
        if type(now) is not int or now < 0:
            raise ValueError("Invalid quorum halt-clear clock")
        halt_id = self._halt_id()
        async with self._store.transaction() as tx:
            existing = await tx.read(QUORUM_HALT_KIND, halt_id)
            if existing is None or not existing.value.get("halted"):
                return {"status": "not_halted", "kind": self._policy.kind}
            await tx.put(
                QUORUM_HALT_KIND,
                halt_id,
                {"halted": False, "kind": self._policy.kind, "cleared_at": now, "reason": reason},
                expected_revision=existing.revision,
            )
            await tx.append_worm_audit(
                event_type="root_quorum_halt_cleared",
                transfer_ref=halt_id,
                occurred_at=now,
                metadata={"kind": self._policy.kind, "reason": reason},
            )
        return {"status": "cleared", "kind": self._policy.kind, "cleared_at": now}

    async def publish(self, request: QuorumPublishRequest, *, now: int) -> dict[str, Any]:
        self._principal.require("tenant:admin")
        self._principal.require("evidence:decrypt")
        request = QuorumPublishRequest.model_validate(request)
        if type(now) is not int or now < 0:
            raise ValueError("Invalid quorum publication clock")
        halt_id = self._halt_id()

        try:
            approved = reconcile_quorum_candidates(request.candidates, self._policy, now=now)
        except QuorumDisagreementError as exc:
            conflicting_snapshot_digests = list(exc.conflicting_snapshot_digests)
            conflicting_root_count = (
                len(conflicting_snapshot_digests) if conflicting_snapshot_digests else len(exc.conflicting_roots)
            )
            async with self._store.transaction() as tx:
                existing_halt = await tx.read(QUORUM_HALT_KIND, halt_id)
                halt_value: dict[str, Any] = {
                    "halted": True,
                    "kind": self._policy.kind,
                    "halted_at": now,
                    "conflicting_roots": list(exc.conflicting_roots),
                }
                if conflicting_snapshot_digests:
                    halt_value["conflicting_snapshot_digests"] = conflicting_snapshot_digests
                await tx.put(
                    QUORUM_HALT_KIND,
                    halt_id,
                    halt_value,
                    expected_revision=existing_halt.revision if existing_halt else None,
                )
                audit_metadata: dict[str, Any] = {
                    "kind": self._policy.kind,
                    "conflicting_root_count": conflicting_root_count,
                    "conflicting_roots": list(exc.conflicting_roots),
                }
                if conflicting_snapshot_digests:
                    audit_metadata["conflicting_snapshot_digests"] = conflicting_snapshot_digests
                await tx.append_worm_audit(
                    event_type="root_quorum_disagreement_halt",
                    transfer_ref=f"{self._policy.kind}:{self._policy.chain_id}",
                    occurred_at=now,
                    metadata=audit_metadata,
                )
            raise

        winning_bundle = next(b for b in request.candidates if b.snapshot == approved)
        if approved.kind == "issuance-root":
            self._principal.require_issuer(approved.issuer_did)

        async def persist(tx):
            halt = await tx.read(QUORUM_HALT_KIND, halt_id)
            if halt is not None and halt.value.get("halted"):
                raise QuorumDisagreementError(
                    "Root quorum is halted after operator disagreement; clear halt before publishing",
                    conflicting_roots=tuple(halt.value.get("conflicting_roots", ())),
                    conflicting_snapshot_digests=tuple(halt.value.get("conflicting_snapshot_digests", ())),
                )
            rid = quorum_head_record_id(approved)
            previous = await tx.read(QUORUM_HEAD_KIND, rid)
            if previous is None:
                if approved.revision != 1:
                    raise RecordConflict("Initial quorum root revision must be one")
            else:
                prev_raw = previous.value.get("snapshot", {})
                prev_snap = RootSnapshot.model_validate(prev_raw)
                if (
                    approved.revision != previous.revision + 1
                    or approved.previous_digest != prev_snap.digest
                    or approved.issued_at < prev_snap.issued_at
                    or approved.chain_id != prev_snap.chain_id
                    or approved.registry_address != prev_snap.registry_address
                    or approved.tree_depth != prev_snap.tree_depth
                ):
                    raise RecordConflict("Quorum root predecessor, audience or tree profile differs")
            await tx.put(
                QUORUM_HEAD_KIND,
                rid,
                winning_bundle.model_dump(mode="json"),
                expected_revision=previous.revision if previous else None,
            )
            await tx.append_worm_audit(
                event_type="root_quorum_published",
                transfer_ref=approved.digest,
                occurred_at=now,
                metadata={
                    "kind": approved.kind,
                    "revision": approved.revision,
                    "root": approved.root,
                    "threshold": self._policy.threshold,
                    "attestation_count": len(winning_bundle.attestations),
                },
            )
            return {
                "schema_version": "clearproof-root-quorum-receipt-v1",
                "status": "published",
                "kind": approved.kind,
                "revision": approved.revision,
                "snapshot_digest": approved.digest,
                "root": approved.root,
                "threshold": self._policy.threshold,
                "attestation_count": len(winning_bundle.attestations),
            }

        return await self._store.run_idempotent(
            "update-root",
            request.idempotency_key,
            request.model_dump(mode="json"),
            persist,
        )
