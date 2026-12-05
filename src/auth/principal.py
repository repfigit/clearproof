"""Tenant/role binding for the pilot API; authentication precedes authorization."""

from __future__ import annotations

from typing import Literal

from fastapi import Depends, HTTPException, Request
from pydantic import Field, ValidationError, model_validator

from src.api.middleware.auth import JWTAuthDependency
from src.protocol.discovery_profile import DiscoveryError, parse_target
from src.protocol.transfer import OpaqueId, Record

Role = Literal[
    "credential:issue",
    "credential:revoke",
    "proof:generate",
    "proof:inspect",
    "proof:consume",
    "evidence:read",
    "evidence:decrypt",
    "evidence:export",
    "events:ingest",
    "facts:ingest",
    "observations:write",
    "usage:read",
    "policy:read",
    "policy:approve",
    "policy:activate",
    "tenant:admin",
]


class Principal(Record):
    tenant_id: OpaqueId
    actor_id: OpaqueId
    roles: tuple[Role, ...] = Field(min_length=1, max_length=16)
    issuer_dids: tuple[str, ...] = Field(default=(), max_length=16)

    @model_validator(mode="after")
    def canonical_scopes(self):
        if len(set(self.roles)) != len(self.roles) or len(set(self.issuer_dids)) != len(self.issuer_dids):
            raise ValueError("Duplicate authorization scope")
        for did in self.issuer_dids:
            if parse_target(did).did != did:
                raise ValueError("Issuer scope requires canonical did:web")
        return self

    def require(self, role: Role) -> None:
        # No implicit wildcard or administrator override.
        if role not in self.roles:
            raise HTTPException(status_code=403, detail="Required role is not granted")

    def require_issuer(
        self, did: str, operation: Literal["credential:issue", "credential:revoke"] = "credential:issue"
    ) -> None:
        self.require(operation)
        if did not in self.issuer_dids:
            raise HTTPException(status_code=403, detail="Issuer is outside the authorized scope")


def principal_from_claims(claims: dict) -> Principal:
    """Only call with claims verified by the configured authentication provider.

    The issuer must assign opaque actor IDs; wallets/names/emails are not used as
    tenant selectors. Roles authorize operations, not factual credential validity.
    """
    roles, issuers = claims.get("roles"), claims.get("issuer_dids", [])
    if type(roles) is not list or type(issuers) is not list:
        raise HTTPException(status_code=403, detail="Tenant-scoped authorization is required")
    try:
        return Principal(
            tenant_id=claims.get("tenant_id"),
            actor_id=claims.get("actor_id"),
            roles=tuple(roles),
            issuer_dids=tuple(issuers),
        )
    except (ValidationError, ValueError, DiscoveryError) as exc:
        raise HTTPException(status_code=403, detail="Invalid tenant-scoped authorization") from exc


async def TenantPrincipalDependency(request: Request, claims: dict = Depends(JWTAuthDependency)) -> Principal:  # noqa: N802
    from src.api.config import resolve_auth_config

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
        }
    return principal_from_claims(claims)
