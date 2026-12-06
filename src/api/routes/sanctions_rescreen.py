"""Continuous sanctions delta re-screening endpoint for active enrollments and sessions."""

from __future__ import annotations

import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response

from src.api.config import require_record_cipher
from src.api.middleware.principal import TenantPrincipalDependency
from src.api.middleware.rate_limit import pilot_rescreen_limiter
from src.api.request_body import read_private_body
from src.auth.principal import Principal
from src.prover.pilot_artifacts import strict_json
from src.services.sanctions_rescreening import SanctionsRescreeningService, SanctionsRescreenRequest
from src.storage.pilot import RecordConflict

router = APIRouter(
    prefix="/pilot/sanctions",
    tags=["pilot-sanctions"],
    dependencies=[Depends(pilot_rescreen_limiter)],
)


def rescreen_time() -> int:
    return int(time.time())


@router.post(
    "/rescreen",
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
    except RecordConflict:
        raise HTTPException(status_code=409, detail="Sanctions rescreening idempotency conflict") from None
