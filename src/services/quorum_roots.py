"""N-of-M multi-operator root quorum publication with disagreement halt and transactional WORM audit."""

from __future__ import annotations

import re
from typing import Any

from pydantic import Field

from src.auth.principal import Principal
from src.protocol.canonical import canonical_bytes, record_digest
from src.protocol.root_quorum import (
    QuorumAttestedRoot,
    QuorumDisagreementError,
    QuorumError,
    RootQuorumPolicy,
    reconcile_quorum_candidates,
)
from src.protocol.root_snapshot import RootSnapshot, SignedRootSnapshot, root_scope_id
from src.protocol.transfer import OpaqueId, Record
from src.storage.database import Database
from src.storage.pilot import PilotStore, RecordConflict
from src.storage.pilot_cipher import RecordCipher

QUORUM_HEAD_KIND = "root-quorum"
QUORUM_HALT_KIND = "root-quorum-halt"
QUORUM_SCHEMA_VERSION = "clearproof-root-quorum-v1"
_PRINTABLE_ASCII_RE = re.compile(r"^[\x20-\x7e]{1,256}$")


def is_quorum_root_record(value: Any) -> bool:
    """Return True when a retained pilot record payload is a ``QuorumAttestedRoot`` bundle."""
    return isinstance(value, dict) and value.get("schema_version") == QUORUM_SCHEMA_VERSION


def quorum_resolved_record_id(halt_id: str, digest: str) -> str:
    """Canonical ``r_``-prefixed 64-char resolution marker key (sorts strictly after hex halt IDs)."""
    return "r_" + record_digest("clearproof/root-quorum-resolved/v1", {"halt_id": halt_id, "digest": digest})[:62]


def quorum_pending_conflict_record_id(halt_id: str, digest: str) -> str:
    """Canonical ``p_``-prefixed per-digest pending conflict key (avoids bounded array caps on the halt record)."""
    return "p_" + record_digest("clearproof/root-quorum-pending/v1", {"halt_id": halt_id, "digest": digest})[:62]


_MAX_HALT_SUMMARY_ITEMS = 64
_PENDING_CONFLICT_PAGE_SIZE = 256


def quorum_halt_record_id(
    kind: str,
    chain_id: int,
    registry_address: str,
    *,
    issuer_did: str | None = None,
) -> str:
    """Canonical 64-hex storage key for a tenant's quorum disagreement halt flag.

    For ``issuance-root``, halts are scoped per ``issuer_did`` so an operator
    disagreement for one issuer never blocks unrelated issuers.
    """
    payload: dict[str, Any] = {
        "kind": kind,
        "chain_id": chain_id,
        "registry_address": registry_address.lower(),
    }
    if issuer_did is not None:
        payload["issuer_did"] = issuer_did
    return record_digest("clearproof/root-quorum-halt/v1", payload)


def quorum_head_record_id_for_scope(kind: str, scope_id: str) -> str:
    """Canonical 64-hex storage key for a quorum-attested root from its ``(kind, root_scope_id)``."""
    return record_digest(
        "clearproof/root-quorum-head/v1",
        {"kind": kind, "scope": scope_id},
    )


def quorum_head_record_id(snapshot: RootSnapshot) -> str:
    """Canonical 64-hex storage key for a quorum-attested root, isolated from SignedRootSnapshot heads."""
    return quorum_head_record_id_for_scope(snapshot.kind, root_scope_id(snapshot))


def root_record_locator(approval: SignedRootSnapshot | QuorumAttestedRoot) -> tuple[str, str]:
    """Single authority mapping a root approval to its ``pilot_records`` ``(kind, record_id)`` slot."""
    if isinstance(approval, QuorumAttestedRoot):
        return QUORUM_HEAD_KIND, quorum_head_record_id(approval.snapshot)
    return approval.snapshot.kind, root_scope_id(approval.snapshot)


async def read_quorum_head(tx, snapshot: RootSnapshot) -> tuple[str, str, Any | None]:
    """Read a quorum head from canonical ``root-quorum`` storage, falling back to its legacy slot.

    Pre-upgrade deployments stored ``QuorumAttestedRoot`` bundles under
    ``(snapshot.kind, root_scope_id(snapshot))``. Once a canonical ``root-quorum``
    head exists for the scope, it is authoritative and the legacy slot is ignored.
    """
    rid = quorum_head_record_id(snapshot)
    head = await tx.read(QUORUM_HEAD_KIND, rid)
    if head is not None:
        return QUORUM_HEAD_KIND, rid, head
    legacy_id = root_scope_id(snapshot)
    legacy = await tx.read(snapshot.kind, legacy_id)
    if legacy is not None and is_quorum_root_record(legacy.value):
        return snapshot.kind, legacy_id, legacy
    return QUORUM_HEAD_KIND, rid, None


async def resolve_root_head(tx, approval: SignedRootSnapshot | QuorumAttestedRoot) -> tuple[str, str, Any | None]:
    """Resolve the active retained ``(kind, record_id, snapshot)`` for a root approval."""
    if isinstance(approval, QuorumAttestedRoot):
        return await read_quorum_head(tx, approval.snapshot)
    kind, rid = root_record_locator(approval)
    return kind, rid, await tx.read(kind, rid)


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

    def _halt_id(self, *, issuer_did: str | None = None) -> str:
        return quorum_halt_record_id(
            self._policy.kind,
            self._policy.chain_id,
            self._policy.registry_address,
            issuer_did=issuer_did,
        )

    async def _is_digest_resolved(self, tx, halt_id: str, digest: str) -> bool:
        marker = await tx.read(QUORUM_HALT_KIND, quorum_resolved_record_id(halt_id, digest))
        return bool(marker is not None and marker.value.get("resolved"))

    async def _record_pending_conflicts_on_tx(self, tx, *, halt_id: str, digests: tuple[str, ...], now: int) -> None:
        """Record each conflicting digest in its own ``p_`` record so unlimited conflicts clear cleanly."""
        for digest in sorted(set(digests)):
            pid = quorum_pending_conflict_record_id(halt_id, digest)
            prior = await tx.read(QUORUM_HALT_KIND, pid)
            if prior is not None and prior.value.get("pending"):
                continue
            await tx.put(
                QUORUM_HALT_KIND,
                pid,
                {"pending": True, "halt_id": halt_id, "digest": digest, "recorded_at": now},
                expected_revision=prior.revision if prior else None,
            )

    async def _write_disagreement_halt_on_tx(
        self,
        tx,
        *,
        halt_id: str,
        existing_halt,
        conflicting_roots: tuple[str, ...],
        conflicting_digests: tuple[str, ...],
        revision: int | None,
        issuer_did: str | None,
        now: int,
    ) -> None:
        merged_roots = sorted(set(conflicting_roots))
        merged_digests = sorted(set(conflicting_digests))
        first_halted_at = now
        if existing_halt is not None and existing_halt.value.get("halted"):
            merged_roots = sorted(set(existing_halt.value.get("conflicting_roots", ())) | set(merged_roots))
            merged_digests = sorted(set(existing_halt.value.get("conflicting_digests", ())) | set(merged_digests))
            first_halted_at = existing_halt.value.get("first_halted_at", existing_halt.value.get("halted_at", now))
        # Materialize ALL retained legacy + incoming digests as individual p_ pending records
        # BEFORE truncating the halt summary so upgraded halts with >64 digests never drop any.
        await self._record_pending_conflicts_on_tx(tx, halt_id=halt_id, digests=tuple(merged_digests), now=now)
        payload: dict[str, Any] = {
            "halted": True,
            "kind": self._policy.kind,
            "chain_id": self._policy.chain_id,
            "registry_address": self._policy.registry_address,
            "first_halted_at": first_halted_at,
            "halted_at": now,
            "revision": revision,
            "conflicting_roots": merged_roots[:_MAX_HALT_SUMMARY_ITEMS],
            "conflicting_digests": merged_digests[:_MAX_HALT_SUMMARY_ITEMS],
        }
        if issuer_did is not None:
            payload["issuer_did"] = issuer_did
        await tx.put(
            QUORUM_HALT_KIND,
            halt_id,
            payload,
            expected_revision=existing_halt.revision if existing_halt else None,
        )
        await tx.append_worm_audit(
            event_type="root_quorum_disagreement_halt",
            transfer_ref=f"{self._policy.kind}:{self._policy.chain_id}",
            occurred_at=now,
            metadata={
                "kind": self._policy.kind,
                "conflicting_root_count": len(conflicting_roots),
                "conflicting_roots": list(conflicting_roots)[:_MAX_HALT_SUMMARY_ITEMS],
            },
        )

    async def clear_halt(
        self,
        *,
        now: int,
        reason: str = "admin_cleared",
        issuer_did: str | None = None,
    ) -> dict[str, Any]:
        """Clear a durable quorum disagreement halt and mark its conflicting digests resolved."""
        self._principal.require("tenant:admin")
        self._principal.require("evidence:decrypt")
        if type(now) is not int or now < 0:
            raise ValueError("Invalid quorum halt-clear clock")
        if type(reason) is not str or not _PRINTABLE_ASCII_RE.fullmatch(reason):
            raise ValueError("Halt clear reason must be 1-256 printable ASCII characters")
        if self._policy.kind == "issuance-root":
            if issuer_did is not None:
                self._principal.require_issuer(issuer_did)
        elif issuer_did is not None:
            raise ValueError("issuer_did is only valid when clearing an issuance-root halt")

        halt_id = self._halt_id(issuer_did=issuer_did)
        async with self._store.transaction() as tx:
            existing = await tx.read(QUORUM_HALT_KIND, halt_id)
            if existing is None or not existing.value.get("halted"):
                if self._policy.kind == "issuance-root" and issuer_did is None:
                    raise ValueError("Clearing an issuance-root halt requires issuer_did")
                return {"status": "not_halted", "kind": self._policy.kind}
            digests_to_resolve = set(existing.value.get("conflicting_digests", ()))
            pending_records: list[tuple[str, Any]] = []
            cursor: str | None = "p_"
            while True:
                page = await tx.record_ids(QUORUM_HALT_KIND, after=cursor, limit=_PENDING_CONFLICT_PAGE_SIZE)
                for rid in page:
                    if not rid.startswith("p_"):
                        break
                    snap = await tx.read(QUORUM_HALT_KIND, rid)
                    if snap is not None and snap.value.get("pending") and snap.value.get("halt_id") == halt_id:
                        digests_to_resolve.add(snap.value["digest"])
                        pending_records.append((rid, snap))
                if len(page) < _PENDING_CONFLICT_PAGE_SIZE or not page[-1].startswith("p_"):
                    break
                cursor = page[-1]
            for digest in sorted(digests_to_resolve):
                marker_id = quorum_resolved_record_id(halt_id, digest)
                prior_marker = await tx.read(QUORUM_HALT_KIND, marker_id)
                await tx.put(
                    QUORUM_HALT_KIND,
                    marker_id,
                    {"resolved": True, "kind": self._policy.kind, "cleared_at": now},
                    expected_revision=prior_marker.revision if prior_marker else None,
                )
            for rid, snap in pending_records:
                await tx.put(
                    QUORUM_HALT_KIND,
                    rid,
                    {**snap.value, "pending": False, "cleared_at": now},
                    expected_revision=snap.revision,
                )
            payload: dict[str, Any] = {
                "halted": False,
                "kind": self._policy.kind,
                "chain_id": self._policy.chain_id,
                "registry_address": self._policy.registry_address,
                "cleared_at": now,
                "reason": reason,
            }
            if issuer_did is not None:
                payload["issuer_did"] = issuer_did
            await tx.put(
                QUORUM_HALT_KIND,
                halt_id,
                payload,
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

        # Enforce issuer authorization on every issuance candidate BEFORE reconciliation or any halt write.
        issuer_did: str | None = None
        if self._policy.kind == "issuance-root":
            issuers_seen: set[str] = set()
            for cand in request.candidates:
                if cand.snapshot.kind != "issuance-root" or cand.snapshot.issuer_did is None:
                    raise QuorumError("Issuance root quorum requires canonical issuer identity")
                self._principal.require_issuer(cand.snapshot.issuer_did)
                issuers_seen.add(cand.snapshot.issuer_did)
            if len(issuers_seen) > 1:
                raise QuorumError("Quorum candidate batch must target a single issuer")
            issuer_did = next(iter(issuers_seen))

        halt_id = self._halt_id(issuer_did=issuer_did)

        try:
            approved = reconcile_quorum_candidates(request.candidates, self._policy, now=now)
        except QuorumDisagreementError as exc:
            async with self._store.transaction() as tx:
                existing_halt = await tx.read(QUORUM_HALT_KIND, halt_id)
                if exc.conflicting_digests and all(
                    [await self._is_digest_resolved(tx, halt_id, d) for d in exc.conflicting_digests]
                ):
                    raise RecordConflict("Conflicting quorum snapshots were already resolved") from None
                await self._write_disagreement_halt_on_tx(
                    tx,
                    halt_id=halt_id,
                    existing_halt=existing_halt,
                    conflicting_roots=exc.conflicting_roots,
                    conflicting_digests=exc.conflicting_digests,
                    revision=exc.revision,
                    issuer_did=issuer_did,
                    now=now,
                )
            raise

        winning_bundle = next(b for b in request.candidates if b.snapshot == approved)

        async def persist(tx):
            halt = await tx.read(QUORUM_HALT_KIND, halt_id)
            rid = quorum_head_record_id(approved)
            prev_kind, prev_id, previous = await read_quorum_head(tx, approved)
            prev_snap: RootSnapshot | None = None
            if previous is not None:
                if prev_kind != QUORUM_HEAD_KIND:
                    try:
                        prev_bundle = QuorumAttestedRoot.model_validate_json(canonical_bytes(previous.value))
                    except ValueError:
                        raise RecordConflict("Legacy quorum root record is invalid") from None
                    prev_snap = prev_bundle.snapshot
                    if (
                        prev_snap.revision != previous.revision
                        or prev_snap.kind != approved.kind
                        or prev_snap.issuer_did != approved.issuer_did
                    ):
                        raise RecordConflict("Legacy quorum root revision or scope differs")
                else:
                    prev_raw = previous.value.get("snapshot", {})
                    prev_snap = RootSnapshot.model_validate(prev_raw)
                # Always detect and record same-revision head disagreements EVEN when the scope is
                # already halted so clear_halt() resolves this conflicting digest too.
                if approved.revision == previous.revision and approved.digest != prev_snap.digest:
                    if await self._is_digest_resolved(tx, halt_id, approved.digest):
                        raise RecordConflict("Conflicting quorum snapshot was already resolved")
                    conflicting_roots = tuple(sorted({prev_snap.root, approved.root}))
                    conflicting_digests = tuple(sorted({prev_snap.digest, approved.digest}))
                    await self._write_disagreement_halt_on_tx(
                        tx,
                        halt_id=halt_id,
                        existing_halt=halt,
                        conflicting_roots=conflicting_roots,
                        conflicting_digests=conflicting_digests,
                        revision=approved.revision,
                        issuer_did=issuer_did,
                        now=now,
                    )
                    return {
                        "status": "halted",
                        "conflicting_roots": list(conflicting_roots),
                        "conflicting_digests": list(conflicting_digests),
                        "revision": approved.revision,
                    }
            if halt is not None and halt.value.get("halted"):
                raise QuorumDisagreementError(
                    "Root quorum is halted after operator disagreement; clear halt before publishing",
                    conflicting_roots=tuple(halt.value.get("conflicting_roots", ())),
                    conflicting_digests=tuple(halt.value.get("conflicting_digests", ())),
                    revision=halt.value.get("revision"),
                )
            if issuer_did is not None:
                legacy_halt = await tx.read(QUORUM_HALT_KIND, self._halt_id(issuer_did=None))
                if legacy_halt is not None and legacy_halt.value.get("halted"):
                    raise QuorumDisagreementError(
                        "Root quorum is halted after operator disagreement; clear halt before publishing",
                        conflicting_roots=tuple(legacy_halt.value.get("conflicting_roots", ())),
                        conflicting_digests=tuple(legacy_halt.value.get("conflicting_digests", ())),
                        revision=legacy_halt.value.get("revision"),
                    )
            if previous is None:
                if approved.revision != 1:
                    raise RecordConflict("Initial quorum root revision must be one")
            else:
                if (
                    approved.revision != previous.revision + 1
                    or approved.previous_digest != prev_snap.digest
                    or approved.issued_at < prev_snap.issued_at
                    or approved.chain_id != prev_snap.chain_id
                    or approved.registry_address != prev_snap.registry_address
                    or approved.tree_depth != prev_snap.tree_depth
                ):
                    raise RecordConflict("Quorum root predecessor, audience or tree profile differs")
            if previous is not None and prev_kind != QUORUM_HEAD_KIND:
                await tx.adopt_quorum_head(
                    rid,
                    winning_bundle.model_dump(mode="json"),
                    legacy_kind=prev_kind,
                    legacy_record_id=prev_id,
                    revision=approved.revision,
                )
            else:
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

        result = await self._store.run_idempotent(
            "update-root",
            request.idempotency_key,
            request.model_dump(mode="json"),
            persist,
        )
        if result.get("status") == "halted":
            cached_digests = tuple(result["conflicting_digests"])
            async with self._store.transaction() as tx:
                current_halt = await tx.read(QUORUM_HALT_KIND, halt_id)
                all_resolved = (
                    current_halt is not None
                    and not current_halt.value.get("halted")
                    and all([await self._is_digest_resolved(tx, halt_id, d) for d in cached_digests])
                )
            if all_resolved:
                raise RecordConflict("Conflicting quorum snapshot was already resolved")
            raise QuorumDisagreementError(
                "Multi-operator root disagreement detected against published revision; halting publication",
                conflicting_roots=tuple(result["conflicting_roots"]),
                conflicting_digests=cached_digests,
                revision=result.get("revision"),
            )
        return result
