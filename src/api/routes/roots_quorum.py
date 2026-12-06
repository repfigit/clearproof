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
from src.protocol.discovery_profile import parse_target
from src.protocol.root_quorum import QuorumDisagreementError, QuorumError, RootQuorumPolicy
from src.protocol.root_snapshot import RootKind
from src.protocol.transfer import Record
from src.prover.pilot_artifacts import strict_json
from src.services.quorum_roots import (
    QUORUM_HALT_KIND,
    QUORUM_HEAD_KIND,
    QuorumPublishRequest,
    QuorumRootService,
    quorum_halt_record_id,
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
            if self.issuer_did is None or parse_target(self.issuer_did).did != self.issuer_did:
                raise ValueError("Clearing an issuance-root halt requires canonical issuer_did")
        elif self.issuer_did is not None:
            raise ValueError("issuer_did is only valid for issuance-root halts")
        return self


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
    return await service.clear_halt(now=quorum_time(), reason=body.reason, issuer_did=body.issuer_did)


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
        quorum_rows = []
        cursor: str | None = None
        for _ in range(_MAX_STATUS_PAGES):
            page = await tx.record_ids(QUORUM_HEAD_KIND, after=cursor, limit=256)
            for record_id in page:
                row = await tx.read(QUORUM_HEAD_KIND, record_id)
                if row is None:  # pragma: no cover
                    continue
                quorum_rows.append((record_id, row))
            if len(page) < 256:
                break
            cursor = page[-1]
        for policy in tenant_policies:
            heads = []
            for record_id, row in quorum_rows:
                snap = row.value.get("snapshot", {})
                if (
                    snap.get("kind") != policy.kind
                    or snap.get("chain_id") != policy.chain_id
                    or snap.get("registry_address") != policy.registry_address
                ):
                    continue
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
                heads.append(head_entry)
            halt_row = await tx.read(
                QUORUM_HALT_KIND, quorum_halt_record_id(policy.kind, policy.chain_id, policy.registry_address)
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
                        (halt_row is not None and halt_row.value.get("halted")) or any(h.get("halted") for h in heads)
                    ),
                    "heads": heads,
                }
            )
    return {
        "schema_version": "clearproof-root-quorum-status-v1",
        "tenant_id": principal.tenant_id,
        "checked_at": quorum_time(),
        "policies": statuses,
    }
