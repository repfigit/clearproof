"""FastAPI dependency that maps verified authentication claims to a tenant Principal."""

from __future__ import annotations

from fastapi import Depends, HTTPException, Request

from src.api.config import resolve_auth_config
from src.api.middleware.auth import JWTAuthDependency
from src.auth.principal import Principal, principal_from_claims


async def TenantPrincipalDependency(request: Request, claims: dict = Depends(JWTAuthDependency)) -> Principal:  # noqa: N802
    config = resolve_auth_config(request)
    mode = config.auth_mode.lower()

    if claims.get("auth_mode") == "tenant-api-key":
        return principal_from_claims(claims)

    if mode == "api-key":
        # A static development key maps to exactly one operator-selected tenant.
        # Header/body/query parameters cannot supply these scopes.
        claims = {
            "tenant_id": config.api_key_tenant_id,
            "actor_id": config.api_key_actor_id,
            "roles": list(config.api_key_roles),
            "issuer_dids": list(config.api_key_issuer_dids),
            "delegable_actors": list(config.api_key_delegable_actors),
        }
    elif mode == "siwe":
        if not config.siwe_tenant_id or not config.siwe_roles:
            raise HTTPException(
                status_code=403,
                detail="SIWE tenant scope is not configured (set SIWE_TENANT_ID and SIWE_ROLES)",
            )
        raw_sub = claims.get("sub")
        # A valid SIWE signature only proves control of *some* wallet. Without an
        # operator allowlist every wallet on the internet would receive the
        # tenant's roles, so an empty allowlist fails closed.
        if not config.siwe_allowed_addresses:
            raise HTTPException(
                status_code=403,
                detail="SIWE address allowlist is not configured (set SIWE_ALLOWED_ADDRESSES)",
            )
        if not isinstance(raw_sub, str) or raw_sub.lower() not in config.siwe_allowed_addresses:
            raise HTTPException(status_code=403, detail="SIWE address is not authorized for this deployment")
        actor_id = config.siwe_actor_id or (raw_sub.lower() if isinstance(raw_sub, str) else raw_sub)
        claims = {
            "tenant_id": config.siwe_tenant_id,
            "actor_id": actor_id,
            "roles": list(config.siwe_roles),
            "issuer_dids": list(config.siwe_issuer_dids),
            "delegable_actors": list(config.siwe_delegable_actors),
        }
    return principal_from_claims(claims)
