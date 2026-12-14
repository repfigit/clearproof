"""Continuous sanctions delta re-screening endpoint for active enrollments and sessions."""

from __future__ import annotations

import time
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response

from src.api.config import require_record_cipher
from src.api.middleware.principal import TenantPrincipalDependency
from src.api.middleware.rate_limit import pilot_rescreen_limiter
from src.api.request_body import read_private_body
from src.auth.principal import Principal
from src.protocol.transfer import Epoch, Hex32, OpaqueId, Record
from src.prover.pilot_artifacts import strict_json
from src.services.sanctions_rescreening import (
    RescreenPageRequired,
    SanctionsRescreeningService,
    SanctionsRescreenRequest,
)
from src.storage.pilot import RecordConflict

router = APIRouter(
    prefix="/pilot/sanctions",
    tags=["pilot-sanctions"],
    dependencies=[Depends(pilot_rescreen_limiter)],
)


class RescreenCounts(Record):
    scanned_credentials: int
    scanned_sessions: int
    hit_credential_count: int
    hit_session_count: int
    revoked_credential_count: int


class RescreenResult(Record):
    tenant_id: OpaqueId
    rescreened_at: Epoch
    sanctions_root: str | None
    sanctions_list_digest: Hex32
    scanned_credentials: int
    scanned_sessions: int
    hit_credential_ids: list[OpaqueId]
    revoked_credential_ids: list[OpaqueId]
    hit_session_ids: list[OpaqueId]
    action_required: bool


class RescreenReport(RescreenResult):
    schema_version: Literal["clearproof-sanctions-rescreen-v1"]


class RescreenPage(RescreenResult):
    """Per-page hits and cumulative counts. Only completed establishes full inventory coverage."""

    schema_version: Literal["clearproof-sanctions-rescreen-page-v1"]
    page: int
    next_page: int | None
    status: Literal["in_progress", "completed", "restart_required"]
    credential_cursor: OpaqueId | None
    session_cursor: OpaqueId | None
    visited: int
    totals: RescreenCounts


def rescreen_time() -> int:
    return int(time.time())


@router.post(
    "/rescreen",
    response_model=RescreenReport | RescreenPage,
    responses={409: {"description": "Request changed, previous page missing or scan already terminal"}},
    summary="Re-screen active tenant enrollments and transfer sessions against updated sanctions addresses",
)
async def rescreen_sanctions(
    request: Request,
    response: Response,
    principal: Principal = Depends(TenantPrincipalDependency),
):
    response.headers["Cache-Control"] = "no-store"
    principal.require("tenant:admin")
    principal.require("evidence:decrypt")
    if request.query_params:
        raise HTTPException(status_code=422, detail="Sanctions rescreening inputs belong in the private body")
    raw = await read_private_body(request, limit=262144)
    try:
        strict_json(raw, limit=262144)
        body = SanctionsRescreenRequest.model_validate_json(raw)
    except (ValueError, TypeError, RecursionError):
        raise HTTPException(status_code=422, detail="Invalid sanctions rescreening request") from None

    db = getattr(request.app.state, "db", None)
    if db is None or not db.is_ready:
        raise HTTPException(status_code=503, detail="Pilot database is unavailable")
    try:
        cipher = require_record_cipher(request)
    except RuntimeError:
        raise HTTPException(status_code=503, detail="Pilot encryption configuration is unavailable") from None

    service = SanctionsRescreeningService(db, cipher, principal)
    try:
        return await service.rescreen(body, now=rescreen_time())
    except RescreenPageRequired:
        raise HTTPException(
            status_code=422, detail="Too many matches for one report. Start again with page 0."
        ) from None
    except RecordConflict:
        raise HTTPException(status_code=409, detail="Sanctions rescreening idempotency conflict") from None
