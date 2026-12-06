"""Tenant/role binding for the pilot API; authentication precedes authorization."""

from __future__ import annotations

from typing import Literal

from fastapi import HTTPException
from pydantic import Field, ValidationError, model_validator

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
    delegable_actors: tuple[OpaqueId, ...] = Field(default=(), max_length=64)
    delegated_by: OpaqueId | None = None

    @model_validator(mode="after")
    def canonical_scopes(self):
        if (
            len(set(self.roles)) != len(self.roles)
            or len(set(self.issuer_dids)) != len(self.issuer_dids)
            or len(set(self.delegable_actors)) != len(self.delegable_actors)
        ):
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
    delegable_actors = claims.get("delegable_actors", [])
    delegated_by = claims.get("delegated_by")
    if (
        type(roles) is not list
        or type(issuers) is not list
        or type(delegable_actors) is not list
        or (delegated_by is not None and type(delegated_by) is not str)
    ):
        raise HTTPException(status_code=403, detail="Tenant-scoped authorization is required")
    try:
        return Principal(
            tenant_id=claims.get("tenant_id"),
            actor_id=claims.get("actor_id"),
            roles=tuple(roles),
            issuer_dids=tuple(issuers),
            delegable_actors=tuple(delegable_actors),
            delegated_by=delegated_by,
        )
    except (ValidationError, ValueError, DiscoveryError) as exc:
        raise HTTPException(status_code=403, detail="Invalid tenant-scoped authorization") from exc
