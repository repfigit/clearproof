"""N-of-M multi-operator root quorum publication endpoint with disagreement halt."""

from __future__ import annotations

import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import Field, model_validator

from src.api.config import require_record_cipher
from src.api.middleware.principal import TenantPrincipalDependency
from src.api.middleware.rate_limit import pilot_quorum_limiter
from src.api.request_body import read_private_body
from src.auth.principal import Principal
from src.protocol.discovery_profile import DiscoveryError, parse_target
from src.protocol.root_quorum import QuorumDisagreementError, QuorumError, RootQuorumPolicy
from src.protocol.root_snapshot import RootKind
from src.protocol.transfer import Record
from src.prover.pilot_artifacts import strict_json
from src.services.quorum_roots import (
    QUORUM_HALT_KIND,
    QUORUM_HEAD_KIND,
    QuorumPublishRequest,
    QuorumRootService,
    is_quorum_root_record,
    quorum_halt_record_id,
    quorum_head_record_id_for_scope,
)
from src.storage.pilot import PilotStore, RecordConflict

router = APIRouter(
    prefix="/pilot/roots",
    tags=["pilot-roots"],
    dependencies=[Depends(pilot_quorum_limiter)],
)


_MAX_STATUS_PAGES = 16


def quorum_time() -> int:
    return int(time.time())


class QuorumClearHaltBody(Record):
    kind: RootKind
    reason: str = Field(default="admin_cleared", min_length=1, max_length=256, pattern=r"^[\x20-\x7e]{1,256}$")
    issuer_did: str | None = Field(default=None, max_length=512)

    @model_validator(mode="after")
    def validate_scope(self):
        if self.kind == "issuance-root":
            if self.issuer_did is not None:
                try:
                    canonical = parse_target(self.issuer_did).did
                except DiscoveryError as exc:
                    raise ValueError("Invalid canonical issuer_did") from exc
                if canonical != self.issuer_did:
                    raise ValueError("Clearing an issuance-root halt requires canonical issuer_did")
        elif self.issuer_did is not None:
            raise ValueError("issuer_did is only valid for issuance-root halts")
        return self


async def _scan_kind(tx, kind: str, *, stop_prefix: str | None = None) -> tuple[list[tuple[str, object]], bool]:
    rows = []
    cursor: str | None = None
    for _ in range(_MAX_STATUS_PAGES):
        page = await tx.record_ids(kind, after=cursor, limit=256)
        for record_id in page:
            if stop_prefix is not None and record_id.startswith(stop_prefix):
                return rows, False
            row = await tx.read(kind, record_id)
            if row is None:  # pragma: no cover
                continue
            rows.append((record_id, row))
        if len(page) < 256:
            return rows, False
        cursor = page[-1]
    more = await tx.record_ids(kind, after=cursor, limit=1)
    if stop_prefix is not None and more and more[0].startswith(stop_prefix):
        return rows, False
    return rows, bool(more)


async def _build_head_entry(tx, policy: RootQuorumPolicy, record_id: str, row, snap: dict) -> dict:
    head_entry = {
        "record_id": record_id,
        "revision": row.revision,
        "root": snap.get("root"),
        "issued_at": snap.get("issued_at"),
        "expires_at": snap.get("expires_at"),
    }
    if policy.kind == "issuance-root":
        issuer_halt = await tx.read(
            QUORUM_HALT_KIND,
            quorum_halt_record_id(
                policy.kind,
                policy.chain_id,
                policy.registry_address,
                issuer_did=snap.get("issuer_did"),
            ),
        )
        head_entry["issuer_did"] = snap.get("issuer_did")
        head_entry["halted"] = bool(issuer_halt is not None and issuer_halt.value.get("halted"))
    return head_entry


@router.post(
    "/quorum-publish",
    status_code=201,
    summary="Publish an N-of-M operator-attested root snapshot (halts on operator disagreement)",
)
async def quorum_publish_root(
    request: Request,
    response: Response,
    principal: Principal = Depends(TenantPrincipalDependency),
):
    response.headers["Cache-Control"] = "no-store"
    principal.require("tenant:admin")
    principal.require("evidence:decrypt")
    if request.query_params:
        raise HTTPException(status_code=422, detail="Quorum publication inputs belong in the private body")
    raw = await read_private_body(request, limit=65536)
    try:
        strict_json(raw, limit=65536)
        body = QuorumPublishRequest.model_validate_json(raw)
    except (ValueError, TypeError, RecursionError):
        raise HTTPException(status_code=422, detail="Invalid root quorum publication request") from None

    policies = getattr(request.app.state, "root_quorum_policies", None)
    if not isinstance(policies, dict):
        raise HTTPException(status_code=503, detail="Root quorum policy configuration is unavailable")
    kind: RootKind = body.candidates[0].snapshot.kind
    policy = policies.get((principal.tenant_id, kind))
    if not isinstance(policy, RootQuorumPolicy):
        raise HTTPException(status_code=404, detail="Root quorum policy is unavailable for this tenant and kind")

    db = getattr(request.app.state, "db", None)
    if db is None or not db.is_ready:
        raise HTTPException(status_code=503, detail="Pilot database is unavailable")
    try:
        cipher = require_record_cipher(request)
    except RuntimeError:
        raise HTTPException(status_code=503, detail="Pilot encryption configuration is unavailable") from None

    service = QuorumRootService(db, cipher, principal, policy)
    try:
        return await service.publish(body, now=quorum_time())
    except QuorumDisagreementError:
        raise HTTPException(
            status_code=409,
            detail="Root quorum halted: independent operators attested conflicting roots",
        ) from None
    except RecordConflict:
        raise HTTPException(status_code=409, detail="Root revision or idempotency conflict") from None
    except (QuorumError, ValueError):
        raise HTTPException(status_code=422, detail="Root quorum threshold, scope, or freshness check failed") from None


async def _build_head_entry(tx, policy: RootQuorumPolicy, record_id: str, row, snap: dict) -> dict:
    head_entry = {
        "record_id": record_id,
        "revision": row.revision,
        "root": snap.get("root"),
        "issued_at": snap.get("issued_at"),
        "expires_at": snap.get("expires_at"),
    }
    if policy.kind == "issuance-root":
        issuer_halt = await tx.read(
            QUORUM_HALT_KIND,
            quorum_halt_record_id(
                policy.kind,
                policy.chain_id,
                policy.registry_address,
                issuer_did=snap.get("issuer_did"),
            ),
        )
        head_entry["issuer_did"] = snap.get("issuer_did")
        head_entry["halted"] = bool(issuer_halt is not None and issuer_halt.value.get("halted"))
    return head_entry


@router.post(
    "/quorum-clear-halt",
    summary="Clear a durable root quorum disagreement halt after operator investigation",
)
async def quorum_clear_halt(
    request: Request,
    response: Response,
    principal: Principal = Depends(TenantPrincipalDependency),
):
    response.headers["Cache-Control"] = "no-store"
    principal.require("tenant:admin")
    principal.require("evidence:decrypt")
    if request.query_params:
        raise HTTPException(status_code=422, detail="Quorum halt-clear inputs belong in the private body")
    raw = await read_private_body(request, limit=4096)
    try:
        strict_json(raw, limit=4096)
        body = QuorumClearHaltBody.model_validate_json(raw)
    except (ValueError, TypeError, RecursionError):
        raise HTTPException(status_code=422, detail="Invalid root quorum halt-clear request") from None

    policies = getattr(request.app.state, "root_quorum_policies", None)
    if not isinstance(policies, dict):
        raise HTTPException(status_code=503, detail="Root quorum policy configuration is unavailable")
    policy = policies.get((principal.tenant_id, body.kind))
    if not isinstance(policy, RootQuorumPolicy):
        raise HTTPException(status_code=404, detail="Root quorum policy is unavailable for this tenant and kind")

    db = getattr(request.app.state, "db", None)
    if db is None or not db.is_ready:
        raise HTTPException(status_code=503, detail="Pilot database is unavailable")
    try:
        cipher = require_record_cipher(request)
    except RuntimeError:
        raise HTTPException(status_code=503, detail="Pilot encryption configuration is unavailable") from None

    service = QuorumRootService(db, cipher, principal, policy)
    try:
        return await service.clear_halt(now=quorum_time(), reason=body.reason, issuer_did=body.issuer_did)
    except ValueError:
        raise HTTPException(status_code=422, detail="Invalid root quorum halt-clear scope or parameters") from None


@router.get(
    "/quorum-status",
    summary="Inspect configured N-of-M root quorum policies and latest retained root heads for the tenant",
)
async def quorum_status(
    request: Request,
    response: Response,
    principal: Principal = Depends(TenantPrincipalDependency),
):
    response.headers["Cache-Control"] = "no-store"
    principal.require("evidence:read")
    principal.require("evidence:decrypt")
    if request.query_params:
        raise HTTPException(status_code=422, detail="Quorum status does not accept query parameters")
    policies = getattr(request.app.state, "root_quorum_policies", None)
    if not isinstance(policies, dict):
        raise HTTPException(status_code=503, detail="Root quorum policy configuration is unavailable")
    tenant_policies = sorted(
        (policy for (tenant_id, _kind), policy in policies.items() if tenant_id == principal.tenant_id),
        key=lambda item: item.kind,
    )
    db = getattr(request.app.state, "db", None)
    if db is None or not db.is_ready:
        raise HTTPException(status_code=503, detail="Pilot database is unavailable")
    try:
        cipher = require_record_cipher(request)
    except RuntimeError:
        raise HTTPException(status_code=503, detail="Pilot encryption configuration is unavailable") from None

    store = PilotStore(db, cipher, principal)
    statuses = []
    async with store.transaction() as tx:
        quorum_rows, heads_truncated = await _scan_kind(tx, QUORUM_HEAD_KIND)
        # Halt IDs are [0-9a-f]{64} while resolution markers are "r_..." and sort strictly after hex.
        halt_rows, halts_truncated = await _scan_kind(tx, QUORUM_HALT_KIND, stop_prefix="r_")
        truncated = heads_truncated or halts_truncated
        for policy in tenant_policies:
            heads = []
            seen_scopes: set[tuple[str, int, str, str | None]] = set()
            for record_id, row in quorum_rows:
                snap = row.value.get("snapshot", {})
                if (
                    snap.get("kind") != policy.kind
                    or snap.get("chain_id") != policy.chain_id
                    or snap.get("registry_address") != policy.registry_address
                ):
                    continue
                seen_scopes.add((policy.kind, policy.chain_id, policy.registry_address, snap.get("issuer_did")))
                heads.append(await _build_head_entry(tx, policy, record_id, row, snap))
            legacy_rows, legacy_truncated = await _scan_kind(tx, policy.kind)
            truncated = truncated or legacy_truncated
            for record_id, row in legacy_rows:
                if not is_quorum_root_record(row.value):
                    continue
                snap = row.value.get("snapshot", {})
                if (
                    snap.get("kind") != policy.kind
                    or snap.get("chain_id") != policy.chain_id
                    or snap.get("registry_address") != policy.registry_address
                ):
                    continue
                scope_key = (policy.kind, policy.chain_id, policy.registry_address, snap.get("issuer_did"))
                if scope_key in seen_scopes:
                    continue
                if await tx.read(QUORUM_HEAD_KIND, quorum_head_record_id_for_scope(policy.kind, record_id)) is not None:
                    continue
                seen_scopes.add(scope_key)
                heads.append(await _build_head_entry(tx, policy, record_id, row, snap))
            halt_row = await tx.read(
                QUORUM_HALT_KIND, quorum_halt_record_id(policy.kind, policy.chain_id, policy.registry_address)
            )
            halted_issuers = sorted(
                {
                    row.value["issuer_did"]
                    for _rid, row in halt_rows
                    if row.value.get("halted")
                    and row.value.get("kind") == policy.kind
                    and row.value.get("chain_id") == policy.chain_id
                    and row.value.get("registry_address") == policy.registry_address
                    and isinstance(row.value.get("issuer_did"), str)
                }
            )
            statuses.append(
                {
                    "kind": policy.kind,
                    "chain_id": policy.chain_id,
                    "registry_address": policy.registry_address,
                    "threshold": policy.threshold,
                    "operator_count": len(policy.authorities),
                    "max_staleness_seconds": policy.max_staleness_seconds,
                    "halted": bool(
                        (halt_row is not None and halt_row.value.get("halted"))
                        or bool(halted_issuers)
                        or any(h.get("halted") for h in heads)
                    ),
                    "halted_issuers": halted_issuers,
                    "heads": heads,
                }
            )
    return {
        "schema_version": "clearproof-root-quorum-status-v1",
        "tenant_id": principal.tenant_id,
        "checked_at": quorum_time(),
        "truncated": truncated,
        "policies": statuses,
    }
