"""Dynamic per-transfer session creation and metadata lookup endpoints."""

import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response

from src.api.config import require_record_cipher
from src.api.middleware.principal import TenantPrincipalDependency
from src.api.middleware.rate_limit import pilot_sessions_limiter
from src.api.request_body import read_private_body
from src.auth.principal import Principal
from src.policy.model import PolicyTrustError
from src.protocol.root_snapshot import RootTrustError
from src.protocol.valuation_approval import ValuationTrustError
from src.prover.pilot_artifacts import strict_json
from src.services.transfer_session import (
    CreateTransferSessionRequest,
    TransferSessionNotFound,
    TransferSessionReadRequest,
    TransferSessionService,
)
from src.services.trust_profile import TrustProfileNotFound
from src.storage.pilot import RecordConflict
from src.storage.pilot_cipher import RecordIntegrityError

router = APIRouter(
    prefix="/pilot/sessions",
    tags=["pilot-sessions"],
    dependencies=[Depends(pilot_sessions_limiter)],
)


def session_time() -> int:
    return int(time.time())


def _service(request: Request, principal: Principal) -> TransferSessionService:
    db = getattr(request.app.state, "db", None)
    if db is None or not db.is_ready:
        raise HTTPException(status_code=503, detail="Pilot database is unavailable")
    try:
        return TransferSessionService(db, require_record_cipher(request), principal)
    except (ValueError, TypeError, RuntimeError):
        raise HTTPException(status_code=503, detail="Pilot transfer session configuration is unavailable") from None


@router.post("", status_code=201, summary="Create a dynamic transfer session bound to a tenant trust profile")
async def create_session(
    request: Request, response: Response, principal: Principal = Depends(TenantPrincipalDependency)
):
    response.headers["Cache-Control"] = "no-store"
    for role in ("proof:generate", "policy:read", "evidence:decrypt"):
        principal.require(role)
    if request.query_params:
        raise HTTPException(status_code=422, detail="Transfer session parameters belong in the private body")
    raw = await read_private_body(request, limit=65536)
    try:
        strict_json(raw, limit=65536)
        body = CreateTransferSessionRequest.model_validate_json(raw)
    except (ValueError, TypeError, RecursionError):
        raise HTTPException(status_code=422, detail="Invalid transfer session input") from None
    svc = _service(request, principal)
    try:
        return await svc.create(body, now=session_time())
    except TrustProfileNotFound:
        raise HTTPException(status_code=404, detail="Referenced trust profile is unavailable") from None
    except RecordConflict:
        raise HTTPException(status_code=409, detail="Transfer session or idempotency conflict") from None
    except (PolicyTrustError, ValuationTrustError, RootTrustError, ValueError):
        raise HTTPException(status_code=422, detail="Transfer session trust or binding checks rejected") from None
    except RecordIntegrityError:
        raise HTTPException(status_code=503, detail="Stored transfer session cannot be read") from None


@router.post("/read", summary="Read non-PII metadata for a dynamic transfer session")
async def read_session(request: Request, response: Response, principal: Principal = Depends(TenantPrincipalDependency)):
    response.headers["Cache-Control"] = "no-store"
    principal.require("proof:inspect")
    principal.require("evidence:decrypt")
    if request.query_params:
        raise HTTPException(status_code=422, detail="Transfer session selectors belong in the private body")
    raw = await read_private_body(request, limit=1024)
    try:
        strict_json(raw, limit=1024)
        body = TransferSessionReadRequest.model_validate_json(raw)
    except (ValueError, TypeError, RecursionError):
        raise HTTPException(status_code=422, detail="Invalid transfer session selector") from None
    svc = _service(request, principal)
    try:
        session = await svc.read(body.session_id)
    except TransferSessionNotFound:
        raise HTTPException(status_code=404, detail="Transfer session is unavailable") from None
    except (ValueError, RecordIntegrityError):
        raise HTTPException(status_code=503, detail="Stored transfer session cannot be read") from None
    return session.metadata()
