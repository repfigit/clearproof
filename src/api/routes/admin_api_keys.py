"""Tenant-admin endpoints for durable, RBAC-scoped, rotatable API keys."""

from __future__ import annotations

import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import Field

from src.api.config import require_record_cipher
from src.api.middleware.principal import TenantPrincipalDependency
from src.api.middleware.rate_limit import pilot_admin_keys_limiter
from src.api.request_body import read_private_body
from src.auth.principal import Principal
from src.protocol.transfer import Epoch, OpaqueId, Record
from src.prover.pilot_artifacts import strict_json
from src.storage.api_keys import (
    ApiKeyConflict,
    ApiKeyNotFound,
    ApiKeyScopeError,
    CreateApiKeyRequest,
    TenantApiKeyStore,
)

router = APIRouter(
    prefix="/pilot/admin/api-keys",
    tags=["pilot-admin-api-keys"],
    dependencies=[Depends(pilot_admin_keys_limiter)],
)


def api_key_time() -> int:
    return int(time.time())


class RotateApiKeyBody(Record):
    expires_at: Epoch | None = Field(default=None)


def _store_and_cipher(request: Request):
    db = getattr(request.app.state, "db", None)
    if db is None or not db.is_ready:
        raise HTTPException(status_code=503, detail="Pilot database is unavailable")
    try:
        cipher = require_record_cipher(request)
    except RuntimeError:
        raise HTTPException(status_code=503, detail="Pilot encryption configuration is unavailable") from None
    return TenantApiKeyStore(db), cipher


@router.post("", status_code=201, summary="Create a durable tenant-scoped API key (secret returned once)")
async def create_api_key(
    request: Request,
    response: Response,
    principal: Principal = Depends(TenantPrincipalDependency),
):
    response.headers["Cache-Control"] = "no-store"
    principal.require("tenant:admin")
    if request.query_params:
        raise HTTPException(status_code=422, detail="API key creation fields belong in the request body")
    raw = await read_private_body(request, limit=4096)
    try:
        strict_json(raw, limit=4096)
        body = CreateApiKeyRequest.model_validate_json(raw)
    except (ValueError, TypeError, RecursionError):
        raise HTTPException(status_code=422, detail="Invalid API key creation request") from None
    store, cipher = _store_and_cipher(request)
    try:
        return await store.create(principal, body, now=api_key_time(), cipher=cipher)
    except ApiKeyScopeError:
        raise HTTPException(
            status_code=403, detail="API key actor or scope exceeds the caller's delegation policy"
        ) from None
    except ValueError:
        raise HTTPException(status_code=422, detail="API key creation parameters rejected") from None


@router.get("", summary="List durable API key metadata for the authenticated tenant")
async def list_api_keys(
    request: Request,
    response: Response,
    principal: Principal = Depends(TenantPrincipalDependency),
):
    response.headers["Cache-Control"] = "no-store"
    principal.require("tenant:admin")
    if request.query_params:
        raise HTTPException(status_code=422, detail="API key listing does not accept query parameters")
    store, _ = _store_and_cipher(request)
    keys = await store.list_keys(principal)
    return {"schema_version": "clearproof-tenant-api-key-list-v1", "tenant_id": principal.tenant_id, "keys": keys}


@router.post("/{key_id}/revoke", summary="Immediately revoke a tenant-scoped API key")
async def revoke_api_key(
    key_id: OpaqueId,
    request: Request,
    response: Response,
    principal: Principal = Depends(TenantPrincipalDependency),
):
    response.headers["Cache-Control"] = "no-store"
    principal.require("tenant:admin")
    if request.query_params:
        raise HTTPException(status_code=422, detail="API key revocation does not accept query parameters")
    store, cipher = _store_and_cipher(request)
    try:
        return await store.revoke(principal, key_id, now=api_key_time(), cipher=cipher)
    except ApiKeyNotFound:
        raise HTTPException(status_code=404, detail="Tenant API key not found") from None


@router.post("/{key_id}/rotate", status_code=201, summary="Atomically revoke an API key and issue a replacement")
async def rotate_api_key(
    key_id: OpaqueId,
    request: Request,
    response: Response,
    principal: Principal = Depends(TenantPrincipalDependency),
):
    response.headers["Cache-Control"] = "no-store"
    principal.require("tenant:admin")
    if request.query_params:
        raise HTTPException(status_code=422, detail="API key rotation parameters belong in the request body")
    raw = await read_private_body(request, limit=1024)
    try:
        if raw in (b"", b"{}"):
            body = RotateApiKeyBody()
        else:
            strict_json(raw, limit=1024)
            body = RotateApiKeyBody.model_validate_json(raw)
    except (ValueError, TypeError, RecursionError):
        raise HTTPException(status_code=422, detail="Invalid API key rotation request") from None
    store, cipher = _store_and_cipher(request)
    try:
        return await store.rotate(principal, key_id, now=api_key_time(), expires_at=body.expires_at, cipher=cipher)
    except ApiKeyScopeError:
        raise HTTPException(
            status_code=403, detail="API key actor or scope exceeds the caller's delegation policy"
        ) from None
    except ApiKeyNotFound:
        raise HTTPException(status_code=404, detail="Tenant API key not found") from None
    except (ApiKeyConflict, ValueError):
        raise HTTPException(status_code=409, detail="Tenant API key cannot be rotated") from None
