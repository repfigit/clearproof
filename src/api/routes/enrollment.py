"""Authenticated pilot enrollment; acceptance is not proof authorization."""

import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import Field

from src.api.config import get_wallet_ownership_config, require_record_cipher
from src.api.middleware.principal import TenantPrincipalDependency
from src.api.middleware.rate_limit import pilot_credential_limiter
from src.api.request_body import read_private_body
from src.auth.principal import Principal
from src.protocol.enrollment import EnrollmentConsent, EnrollmentError
from src.protocol.transfer import OpaqueId, Record
from src.prover.pilot_artifacts import strict_json
from src.services.enrollment import EnrollmentIneligible, EnrollmentNotFound, EnrollmentService, RevocationRequest
from src.services.enrollment_inventory import (
    EnrollmentBackfillPage,
    EnrollmentBackfillRequest,
    EnrollmentInventoryPage,
    EnrollmentInventoryService,
    EnrollmentPageRequest,
)
from src.storage.pilot import RecordConflict
from src.storage.pilot_cipher import RecordIntegrityError

router = APIRouter(
    prefix="/pilot/credential",
    tags=["pilot-credential"],
    dependencies=[Depends(pilot_credential_limiter)],
)


@router.post("/list", summary="Discover scoped enrolled credentials with bounded live pagination")
async def list_enrollment(
    request: Request, response: Response, principal: Principal = Depends(TenantPrincipalDependency)
) -> EnrollmentInventoryPage:
    response.headers["Cache-Control"] = "no-store"
    principal.require("credential:issue")
    principal.require("evidence:decrypt")
    if request.query_params:
        raise HTTPException(status_code=422, detail="Inventory selectors belong in the private body")
    raw = await read_private_body(request, limit=1024)
    try:
        strict_json(raw, limit=1024)
        page = EnrollmentPageRequest.model_validate_json(raw)
    except (ValueError, TypeError, RecursionError):
        raise HTTPException(status_code=422, detail="Invalid enrollment inventory page") from None
    principal.require_issuer(page.issuer_did)
    db = getattr(request.app.state, "db", None)
    if db is None or not db.is_ready:
        raise HTTPException(status_code=503, detail="Pilot database is unavailable")
    try:
        cfg = get_wallet_ownership_config(request)
        service = EnrollmentInventoryService(
            db,
            require_record_cipher(request),
            principal,
            chain_id=cfg.chain_id,
            registry_address=cfg.registry_address,
        )
        return await service.page(page, now=int(time.time()))
    except (KeyError, ValueError, TypeError, RuntimeError, TimeoutError, RecordIntegrityError):
        raise HTTPException(status_code=503, detail="Enrollment inventory is unavailable") from None


@router.post("/backfill", summary="Validate and index one retained enrollment page")
async def backfill_enrollment_inventory(
    request: Request, response: Response, principal: Principal = Depends(TenantPrincipalDependency)
) -> EnrollmentBackfillPage:
    response.headers["Cache-Control"] = "no-store"
    principal.require("tenant:admin")
    principal.require("credential:issue")
    principal.require("evidence:decrypt")
    if request.query_params:
        raise HTTPException(status_code=422, detail="Inventory selectors belong in the private body")
    raw = await read_private_body(request, limit=1024)
    try:
        strict_json(raw, limit=1024)
        page = EnrollmentBackfillRequest.model_validate_json(raw)
    except (ValueError, TypeError, RecursionError):
        raise HTTPException(status_code=422, detail="Invalid enrollment backfill page") from None
    db = getattr(request.app.state, "db", None)
    if db is None or not db.is_ready:
        raise HTTPException(status_code=503, detail="Pilot database is unavailable")
    try:
        cfg = get_wallet_ownership_config(request)
        service = EnrollmentInventoryService(
            db,
            require_record_cipher(request),
            principal,
            chain_id=cfg.chain_id,
            registry_address=cfg.registry_address,
        )
        return EnrollmentBackfillPage(**await service.backfill_page(after=page.after, limit=page.limit))
    except (KeyError, ValueError, TypeError, RuntimeError, TimeoutError, RecordIntegrityError):
        raise HTTPException(status_code=503, detail="Enrollment backfill is unavailable") from None


class EnrollmentRequest(Record):
    consent: EnrollmentConsent
    signature: str = Field(pattern=r"^0x[0-9a-f]{130}$", min_length=132, max_length=132)
    idempotency_key: OpaqueId


def enrollment_service(
    request: Request, principal: Principal = Depends(TenantPrincipalDependency)
) -> EnrollmentService:
    db = getattr(request.app.state, "db", None)
    if db is None or not db.is_ready:
        raise HTTPException(status_code=503, detail="Pilot database is unavailable")
    try:
        cfg = get_wallet_ownership_config(request)
        cipher = require_record_cipher(request)
        return EnrollmentService(
            db, cipher, principal, chain_id=int(cfg.chain_id), registry_address=cfg.registry_address
        )
    except (KeyError, ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=503, detail="Pilot enrollment configuration is unavailable") from exc


@router.post("/enroll", summary="Record wallet-authorized enrollment pending root publication")
async def enroll(request: EnrollmentRequest, service: EnrollmentService = Depends(enrollment_service)):
    try:
        return await service.enroll(
            request.consent, request.signature, idempotency_key=request.idempotency_key, now=int(time.time())
        )
    except EnrollmentError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except RecordConflict as exc:
        raise HTTPException(status_code=409, detail="Enrollment or idempotency key already exists") from exc


@router.post("/revoke", summary="Revoke an enrolled credential in durable tenant state")
async def revoke(request: RevocationRequest, service: EnrollmentService = Depends(enrollment_service)):
    try:
        return await service.revoke(request, now=int(time.time()))
    except EnrollmentNotFound as exc:
        raise HTTPException(status_code=404, detail="Enrollment not found") from exc
    except EnrollmentIneligible as exc:
        raise HTTPException(status_code=422, detail="Revocation timestamp is invalid") from exc
    except RecordConflict as exc:
        raise HTTPException(status_code=409, detail="Revocation or idempotency key already exists") from exc
