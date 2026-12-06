"""Tenant-scoped encrypted trust profile management endpoints."""

from fastapi import APIRouter, Depends, HTTPException, Request, Response

from src.api.config import require_record_cipher
from src.api.middleware.principal import TenantPrincipalDependency
from src.api.middleware.rate_limit import pilot_profiles_limiter
from src.api.request_body import read_private_body
from src.auth.principal import Principal
from src.prover.pilot_artifacts import strict_json
from src.services.trust_profile import (
    TrustProfileNotFound,
    TrustProfileReadRequest,
    TrustProfileService,
    TrustProfileUpsertRequest,
)
from src.storage.pilot import RecordConflict
from src.storage.pilot_cipher import RecordIntegrityError

router = APIRouter(
    prefix="/pilot/profiles",
    tags=["pilot-profiles"],
    dependencies=[Depends(pilot_profiles_limiter)],
)


def _service(request: Request, principal: Principal) -> TrustProfileService:
    db = getattr(request.app.state, "db", None)
    if db is None or not db.is_ready:
        raise HTTPException(status_code=503, detail="Pilot database is unavailable")
    try:
        return TrustProfileService(db, require_record_cipher(request), principal)
    except (ValueError, TypeError, RuntimeError):
        raise HTTPException(status_code=503, detail="Pilot trust profile configuration is unavailable") from None


@router.post("", summary="Create or update a tenant trust profile in encrypted storage")
async def upsert_profile(
    request: Request, response: Response, principal: Principal = Depends(TenantPrincipalDependency)
):
    response.headers["Cache-Control"] = "no-store"
    principal.require("tenant:admin")
    principal.require("evidence:decrypt")
    if request.query_params:
        raise HTTPException(status_code=422, detail="Trust profile parameters belong in the private body")
    raw = await read_private_body(request, limit=65536)
    try:
        strict_json(raw, limit=65536)
        body = TrustProfileUpsertRequest.model_validate_json(raw)
    except (ValueError, TypeError, RecursionError):
        raise HTTPException(status_code=422, detail="Invalid trust profile input") from None
    svc = _service(request, principal)
    try:
        return await svc.upsert(body)
    except RecordConflict:
        raise HTTPException(status_code=409, detail="Trust profile revision conflict") from None
    except ValueError:
        raise HTTPException(status_code=422, detail="Trust profile scope or validation rejected") from None
    except RecordIntegrityError:
        raise HTTPException(status_code=503, detail="Stored trust profile cannot be read") from None


@router.post("/read", summary="Read an encrypted tenant trust profile by ID and optional revision")
async def read_profile(request: Request, response: Response, principal: Principal = Depends(TenantPrincipalDependency)):
    response.headers["Cache-Control"] = "no-store"
    principal.require("policy:read")
    principal.require("evidence:decrypt")
    if request.query_params:
        raise HTTPException(status_code=422, detail="Trust profile selectors belong in the private body")
    raw = await read_private_body(request, limit=1024)
    try:
        strict_json(raw, limit=1024)
        body = TrustProfileReadRequest.model_validate_json(raw)
    except (ValueError, TypeError, RecursionError):
        raise HTTPException(status_code=422, detail="Invalid trust profile selector") from None
    svc = _service(request, principal)
    try:
        revision, profile = await svc.read(body.profile_id, revision=body.revision)
    except TrustProfileNotFound:
        raise HTTPException(status_code=404, detail="Trust profile is unavailable") from None
    except (ValueError, RecordIntegrityError):
        raise HTTPException(status_code=503, detail="Stored trust profile cannot be read") from None
    return {
        "schema_version": "clearproof-trust-profile-view-v1",
        "profile_id": profile.profile_id,
        "tenant_id": profile.tenant_id,
        "revision": revision,
        "digest": profile.digest,
        "profile": profile.model_dump(mode="json"),
    }
