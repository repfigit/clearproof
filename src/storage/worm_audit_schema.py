"""PostgreSQL schema for tenant-scoped append-only (WORM) hash-chained audit ledger."""

WORM_AUDIT_MIGRATION = """
CREATE TABLE IF NOT EXISTS pilot_worm_audit (
    tenant_id TEXT NOT NULL,
    sequence BIGINT NOT NULL CHECK (sequence BETWEEN 1 AND 9007199254740991),
    entry_id TEXT NOT NULL CHECK (entry_id ~ '^[0-9a-f]{64}$' AND length(entry_id) = 64),
    prev_hash TEXT NOT NULL CHECK (prev_hash ~ '^[0-9a-f]{64}$' AND length(prev_hash) = 64),
    entry_hash TEXT NOT NULL CHECK (entry_hash ~ '^[0-9a-f]{64}$' AND length(entry_hash) = 64),
    event_type TEXT NOT NULL CHECK (length(event_type) BETWEEN 1 AND 64),
    occurred_at BIGINT NOT NULL CHECK (occurred_at BETWEEN 0 AND 9007199254740991),
    key_id TEXT NOT NULL CHECK (length(key_id) = 64),
    content_tag TEXT NOT NULL CHECK (length(content_tag) = 64),
    nonce BYTEA NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext BYTEA NOT NULL CHECK (octet_length(ciphertext) BETWEEN 16 AND 65552),
    PRIMARY KEY (tenant_id, sequence),
    UNIQUE (tenant_id, entry_id),
    UNIQUE (tenant_id, entry_hash),
    CHECK (tenant_id ~ '^[a-z0-9][a-z0-9_-]{0,63}$' AND tenant_id !~ '[^a-z0-9_-]')
);

CREATE OR REPLACE FUNCTION prevent_pilot_worm_audit_mutation() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'pilot_worm_audit is append-only (WORM)';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS pilot_worm_audit_no_update_delete ON pilot_worm_audit;
CREATE TRIGGER pilot_worm_audit_no_update_delete
    BEFORE UPDATE OR DELETE ON pilot_worm_audit
    FOR EACH ROW EXECUTE FUNCTION prevent_pilot_worm_audit_mutation();
"""
