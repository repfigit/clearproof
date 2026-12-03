"""N-of-M multi-operator root quorum publication with disagreement halt and transactional WORM audit."""

from __future__ import annotations

from typing import Any

from pydantic import Field

from src.auth.principal import Principal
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


class QuorumPublishRequest(Record):
    candidates: tuple[QuorumAttestedRoot, ...] = Field(min_length=1, max_length=16)
    idempotency_key: OpaqueId


class QuorumRootService:
    """Publishes multi-operator quorum-attested roots with fail-closed disagreement halts."""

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

    async def publish(self, request: QuorumPublishRequest, *, now: int) -> dict[str, Any]:
        self._principal.require("tenant:admin")
        self._principal.require("evidence:decrypt")
        request = QuorumPublishRequest.model_validate(request)
        if type(now) is not int or now < 0:
            raise ValueError("Invalid quorum publication clock")

        try:
            approved = reconcile_quorum_candidates(request.candidates, self._policy, now=now)
        except QuorumDisagreementError as exc:
            async with self._store.transaction() as tx:
                await tx.append_worm_audit(
                    event_type="root_quorum_disagreement_halt",
                    transfer_ref=f"{self._policy.kind}:{self._policy.chain_id}",
                    occurred_at=now,
                    metadata={
                        "kind": self._policy.kind,
                        "conflicting_root_count": len(exc.conflicting_roots),
                        "conflicting_roots": list(exc.conflicting_roots),
                    },
                )
            raise

        winning_bundle = next(b for b in request.candidates if b.snapshot == approved)
        if approved.kind == "issuance-root":
            self._principal.require_issuer(approved.issuer_did)

        async def persist(tx):
            rid = root_scope_id(approved)
            previous = await tx.read(approved.kind, rid)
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
                approved.kind,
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
