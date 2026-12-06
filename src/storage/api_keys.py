"""Durable PostgreSQL store for multi-tenant, RBAC-scoped, rotatable API keys."""

from __future__ import annotations

import hashlib
import secrets
from typing import Any

from psycopg.rows import dict_row
from pydantic import Field, model_validator

from src.auth.principal import Principal, Role
from src.protocol.transfer import Epoch, OpaqueId, Record
from src.storage.database import Database
from src.storage.pilot_cipher import RecordCipher
from src.storage.worm_audit import WormAuditAppendRequest, append_worm_entry_on_conn


class ApiKeyNotFound(LookupError):
    """Requested tenant API key does not exist or belongs to another tenant."""


class ApiKeyConflict(ValueError):
    """API key is already revoked or invalid for the requested operation."""


class ApiKeyScopeError(PermissionError):
    """Requested API key scope exceeds the delegating administrator's own scope."""


def hash_api_key(raw_key: str) -> str:
    """Return lowercase 64-char hex SHA-256 digest of a raw API key secret."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def generate_api_key_secret() -> tuple[str, str, str]:
    """Generate a fresh secret (`cp_live_...`), its key_prefix, and its SHA-256 hash."""
    raw = "cp_live_" + secrets.token_urlsafe(32)
    return raw, raw[:16], hash_api_key(raw)


def require_delegable_scope(principal: Principal, roles, issuer_dids, *, actor_id: str) -> None:
    """Refuse to hand out a key whose actor or scope exceeds the administrator's delegation policy.

    ``tenant:admin`` manages keys; it is not a superuser grant. Without this
    check an admin lacking ``evidence:decrypt`` or ``proof:consume`` could mint
    (or rotate into its hands) a key that holds them, or assume another actor's
    identity to reach that actor's proof jobs, challenges, or source authorities.
    """
    if actor_id != principal.actor_id and (
        principal.delegated_by is not None or actor_id not in principal.delegable_actors
    ):
        raise ApiKeyScopeError("API key target actor is outside the caller's delegation policy")
    if not set(roles) <= set(principal.roles) or not set(issuer_dids) <= set(principal.issuer_dids):
        raise ApiKeyScopeError("API key scope exceeds the caller's own roles or issuer scopes")


class CreateApiKeyRequest(Record):
    actor_id: OpaqueId
    roles: tuple[Role, ...] = Field(min_length=1, max_length=16)
    issuer_dids: tuple[str, ...] = Field(default=(), max_length=16)
    label: str = Field(default="", max_length=128)
    expires_at: Epoch | None = None

    @model_validator(mode="after")
    def validate_scope(self):
        Principal(
            tenant_id="scope-check",
            actor_id=self.actor_id,
            roles=self.roles,
            issuer_dids=self.issuer_dids,
        )
        return self


class TenantApiKeyStore:
    """PostgreSQL-backed multi-tenant API key lifecycle and authentication store."""

    def __init__(self, db: Database):
        self._db = db

    @staticmethod
    def _summary(row: dict[str, Any]) -> dict[str, Any]:
        return {
            "key_id": row["key_id"],
            "tenant_id": row["tenant_id"],
            "actor_id": row["actor_id"],
            "key_prefix": row["key_prefix"],
            "roles": list(row["roles"]),
            "issuer_dids": list(row["issuer_dids"]),
            "label": row["label"],
            "created_at": int(row["created_at"]),
            "expires_at": int(row["expires_at"]) if row["expires_at"] is not None else None,
            "revoked_at": int(row["revoked_at"]) if row["revoked_at"] is not None else None,
            "created_by": row["created_by"],
        }

    async def create(
        self,
        principal: Principal,
        request: CreateApiKeyRequest,
        *,
        now: int,
        cipher: RecordCipher | None = None,
    ) -> dict[str, Any]:
        principal = Principal.model_validate(principal)
        principal.require("tenant:admin")
        request = CreateApiKeyRequest.model_validate(request)
        require_delegable_scope(principal, request.roles, request.issuer_dids, actor_id=request.actor_id)
        if type(now) is not int or now < 0:
            raise ValueError("Invalid API key creation clock")
        if request.expires_at is not None and request.expires_at <= now:
            raise ValueError("API key expires_at must be strictly after creation time")

        key_id = "k_" + secrets.token_hex(12)
        raw_secret, prefix, key_hash = generate_api_key_secret()
        # Preserve original delegator attribution when a delegated admin creates a same-actor key.
        effective_created_by = principal.delegated_by or principal.actor_id
        async with self._db.connection() as conn, conn.transaction():
            async with conn.cursor(row_factory=dict_row) as cur:
                await cur.execute(
                    "INSERT INTO tenant_api_keys "
                    "(key_id, tenant_id, actor_id, key_hash, key_prefix, roles, issuer_dids, "
                    " label, created_at, expires_at, created_by, actor_delegation_verified) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, TRUE) "
                    "RETURNING key_id, tenant_id, actor_id, key_prefix, roles, issuer_dids, "
                    "          label, created_at, expires_at, revoked_at, created_by",
                    (
                        key_id,
                        principal.tenant_id,
                        request.actor_id,
                        key_hash,
                        prefix,
                        list(request.roles),
                        list(request.issuer_dids),
                        request.label,
                        now,
                        request.expires_at,
                        effective_created_by,
                    ),
                )
                row = await cur.fetchone()
            if cipher is not None:
                await append_worm_entry_on_conn(
                    conn,
                    cipher,
                    principal,
                    WormAuditAppendRequest(
                        event_type="api_key_created",
                        transfer_ref=key_id,
                        occurred_at=now,
                        metadata={
                            "actor_id": request.actor_id,
                            "delegated_by": effective_created_by,
                            "role_count": len(request.roles),
                        },
                    ),
                )
        return {
            "schema_version": "clearproof-tenant-api-key-v1",
            "api_key": raw_secret,
            **self._summary(row),
        }

    async def authenticate(self, raw_key: str, *, now: int) -> Principal | None:
        if type(raw_key) is not str or not raw_key or type(now) is not int or now < 0:
            return None
        key_hash = hash_api_key(raw_key)
        async with self._db.connection() as conn:
            async with conn.cursor(row_factory=dict_row) as cur:
                await cur.execute(
                    "SELECT tenant_id, actor_id, roles, issuer_dids, expires_at, revoked_at, "
                    "       created_by, actor_delegation_verified "
                    "FROM tenant_api_keys WHERE key_hash = %s",
                    (key_hash,),
                )
                row = await cur.fetchone()
        if row is None:
            return None
        if row["revoked_at"] is not None:
            return None
        if row["expires_at"] is not None and now >= int(row["expires_at"]):
            return None
        created_by = row.get("created_by")
        is_cross_actor = bool(created_by and created_by != row["actor_id"])
        if is_cross_actor and not row.get("actor_delegation_verified", False):
            # Fail closed on pre-policy cross-actor keys until explicitly rotated/re-issued.
            return None
        return Principal(
            tenant_id=row["tenant_id"],
            actor_id=row["actor_id"],
            roles=tuple(row["roles"]),
            issuer_dids=tuple(row["issuer_dids"]),
            delegated_by=created_by if is_cross_actor else None,
        )

    async def list_keys(self, principal: Principal) -> list[dict[str, Any]]:
        principal = Principal.model_validate(principal)
        principal.require("tenant:admin")
        async with self._db.connection() as conn:
            async with conn.cursor(row_factory=dict_row) as cur:
                await cur.execute(
                    "SELECT key_id, tenant_id, actor_id, key_prefix, roles, issuer_dids, "
                    "       label, created_at, expires_at, revoked_at, created_by "
                    "FROM tenant_api_keys WHERE tenant_id = %s "
                    "ORDER BY created_at DESC, key_id ASC LIMIT 256",
                    (principal.tenant_id,),
                )
                rows = await cur.fetchall()
        return [self._summary(row) for row in rows]

    async def revoke(
        self,
        principal: Principal,
        key_id: str,
        *,
        now: int,
        cipher: RecordCipher | None = None,
    ) -> dict[str, Any]:
        principal = Principal.model_validate(principal)
        principal.require("tenant:admin")
        if type(now) is not int or now < 0:
            raise ValueError("Invalid API key revocation clock")
        async with self._db.connection() as conn, conn.transaction():
            async with conn.cursor(row_factory=dict_row) as cur:
                await cur.execute(
                    "SELECT key_id, tenant_id, actor_id, key_prefix, roles, issuer_dids, "
                    "       label, created_at, expires_at, revoked_at, created_by "
                    "FROM tenant_api_keys WHERE tenant_id = %s AND key_id = %s FOR UPDATE",
                    (principal.tenant_id, key_id),
                )
                row = await cur.fetchone()
                if row is None:
                    raise ApiKeyNotFound("Tenant API key not found")
                if row["revoked_at"] is not None:
                    return self._summary(row)
                await cur.execute(
                    "UPDATE tenant_api_keys SET revoked_at = %s WHERE tenant_id = %s AND key_id = %s "
                    "RETURNING key_id, tenant_id, actor_id, key_prefix, roles, issuer_dids, "
                    "          label, created_at, expires_at, revoked_at, created_by",
                    (now, principal.tenant_id, key_id),
                )
                updated = await cur.fetchone()
            if cipher is not None:
                await append_worm_entry_on_conn(
                    conn,
                    cipher,
                    principal,
                    WormAuditAppendRequest(
                        event_type="api_key_revoked",
                        transfer_ref=key_id,
                        occurred_at=now,
                        metadata={"actor_id": updated["actor_id"]},
                    ),
                )
        return self._summary(updated)

    async def rotate(
        self,
        principal: Principal,
        key_id: str,
        *,
        now: int,
        expires_at: int | None = None,
        cipher: RecordCipher | None = None,
    ) -> dict[str, Any]:
        principal = Principal.model_validate(principal)
        principal.require("tenant:admin")
        if type(now) is not int or now < 0:
            raise ValueError("Invalid API key rotation clock")
        if expires_at is not None and (type(expires_at) is not int or expires_at <= now):
            raise ValueError("Replacement expires_at must be strictly after rotation time")

        new_key_id = "k_" + secrets.token_hex(12)
        raw_secret, prefix, key_hash = generate_api_key_secret()
        async with self._db.connection() as conn, conn.transaction():
            async with conn.cursor(row_factory=dict_row) as cur:
                await cur.execute(
                    "SELECT key_id, tenant_id, actor_id, roles, issuer_dids, label, expires_at, revoked_at "
                    "FROM tenant_api_keys WHERE tenant_id = %s AND key_id = %s FOR UPDATE",
                    (principal.tenant_id, key_id),
                )
                old = await cur.fetchone()
                if old is None:
                    raise ApiKeyNotFound("Tenant API key not found")
                if old["revoked_at"] is not None:
                    raise ApiKeyConflict("Cannot rotate an already revoked API key")
                # Rotation returns a fresh secret for the old key's actor and scope, so it is a delegation too.
                require_delegable_scope(principal, old["roles"], old["issuer_dids"], actor_id=old["actor_id"])
                await cur.execute(
                    "UPDATE tenant_api_keys SET revoked_at = %s WHERE tenant_id = %s AND key_id = %s",
                    (now, principal.tenant_id, key_id),
                )
                effective_expires = expires_at
                effective_created_by = principal.delegated_by or principal.actor_id
                await cur.execute(
                    "INSERT INTO tenant_api_keys "
                    "(key_id, tenant_id, actor_id, key_hash, key_prefix, roles, issuer_dids, "
                    " label, created_at, expires_at, created_by, actor_delegation_verified) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, TRUE) "
                    "RETURNING key_id, tenant_id, actor_id, key_prefix, roles, issuer_dids, "
                    "          label, created_at, expires_at, revoked_at, created_by",
                    (
                        new_key_id,
                        principal.tenant_id,
                        old["actor_id"],
                        key_hash,
                        prefix,
                        list(old["roles"]),
                        list(old["issuer_dids"]),
                        old["label"],
                        now,
                        effective_expires,
                        effective_created_by,
                    ),
                )
                created = await cur.fetchone()
            if cipher is not None:
                await append_worm_entry_on_conn(
                    conn,
                    cipher,
                    principal,
                    WormAuditAppendRequest(
                        event_type="api_key_rotated",
                        transfer_ref=new_key_id,
                        occurred_at=now,
                        metadata={
                            "replaced_key_id": key_id,
                            "actor_id": old["actor_id"],
                            "delegated_by": effective_created_by,
                        },
                    ),
                )
        return {
            "schema_version": "clearproof-tenant-api-key-v1",
            "api_key": raw_secret,
            "replaced_key_id": key_id,
            **self._summary(created),
        }
