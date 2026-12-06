"""PostgreSQL schema for multi-worker durable TRP-v3 bilateral request replay protection."""

BILATERAL_REPLAY_MIGRATION = """
CREATE TABLE IF NOT EXISTS pilot_bilateral_replay (
    recipient_did TEXT NOT NULL CHECK (length(recipient_did) BETWEEN 1 AND 512),
    request_id TEXT NOT NULL CHECK (request_id ~ '^[0-9a-f]{64}$' AND length(request_id) = 64),
    sender_did TEXT NOT NULL CHECK (length(sender_did) BETWEEN 1 AND 512),
    received_at BIGINT NOT NULL CHECK (received_at BETWEEN 0 AND 9007199254740991),
    PRIMARY KEY (recipient_did, request_id)
);

CREATE INDEX IF NOT EXISTS idx_pilot_bilateral_replay_received
    ON pilot_bilateral_replay (received_at DESC);
"""

BILATERAL_REPLAY_RESPONSE_CACHE_MIGRATION = """
ALTER TABLE pilot_bilateral_replay
    ADD COLUMN IF NOT EXISTS request_digest TEXT
        CHECK (request_digest IS NULL OR (request_digest ~ '^[0-9a-f]{64}$' AND length(request_digest) = 64)),
    ADD COLUMN IF NOT EXISTS response_json TEXT;
"""
