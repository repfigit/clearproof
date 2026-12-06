"""PostgreSQL schema for durable multi-tenant, RBAC-scoped, rotatable API keys."""

TENANT_API_KEYS_MIGRATION = """
CREATE TABLE IF NOT EXISTS tenant_api_keys (
    key_id TEXT PRIMARY KEY CHECK (key_id ~ '^[a-z0-9][a-z0-9_-]{0,63}$'),
    tenant_id TEXT NOT NULL CHECK (tenant_id ~ '^[a-z0-9][a-z0-9_-]{0,63}$' AND tenant_id !~ '[^a-z0-9_-]'),
    actor_id TEXT NOT NULL CHECK (actor_id ~ '^[a-z0-9][a-z0-9_-]{0,63}$' AND actor_id !~ '[^a-z0-9_-]'),
    key_hash TEXT NOT NULL UNIQUE CHECK (key_hash ~ '^[0-9a-f]{64}$' AND length(key_hash) = 64),
    key_prefix TEXT NOT NULL CHECK (length(key_prefix) BETWEEN 8 AND 20),
    roles TEXT[] NOT NULL CHECK (cardinality(roles) BETWEEN 1 AND 16),
    issuer_dids TEXT[] NOT NULL DEFAULT '{}' CHECK (cardinality(issuer_dids) <= 16),
    label TEXT NOT NULL DEFAULT '' CHECK (length(label) <= 128),
    created_at BIGINT NOT NULL CHECK (created_at BETWEEN 0 AND 9007199254740991),
    expires_at BIGINT CHECK (expires_at IS NULL OR expires_at > created_at),
    revoked_at BIGINT CHECK (revoked_at IS NULL OR revoked_at >= created_at),
    created_by TEXT NOT NULL CHECK (created_by ~ '^[a-z0-9][a-z0-9_-]{0,63}$')
);

CREATE INDEX IF NOT EXISTS idx_tenant_api_keys_tenant
    ON tenant_api_keys (tenant_id, created_at DESC);
"""

TENANT_API_KEYS_DELEGATION_VERIFIED_MIGRATION = """
ALTER TABLE tenant_api_keys
    ADD COLUMN IF NOT EXISTS actor_delegation_verified BOOLEAN NOT NULL DEFAULT FALSE;
"""
