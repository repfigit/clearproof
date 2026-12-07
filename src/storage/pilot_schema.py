"""Additive tenant storage. Legacy unscoped rows are not assigned an owner implicitly."""

PILOT_SCHEMA = """
CREATE TABLE pilot_records (
    tenant_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    record_id TEXT NOT NULL,
    revision BIGINT NOT NULL CHECK (revision BETWEEN 1 AND 9007199254740991),
    key_id TEXT NOT NULL CHECK (length(key_id) = 64),
    content_tag TEXT NOT NULL CHECK (length(content_tag) = 64),
    nonce BYTEA NOT NULL CHECK (octet_length(nonce) = 12),
    ciphertext BYTEA NOT NULL CHECK (octet_length(ciphertext) BETWEEN 16 AND 65552),
    PRIMARY KEY (tenant_id, kind, record_id, revision),
    CHECK (tenant_id ~ '^[a-z0-9][a-z0-9_-]{0,63}$' AND tenant_id !~ '[^a-z0-9_-]'),
    CHECK (record_id ~ '^[a-z0-9][a-z0-9_-]{0,63}$' AND record_id !~ '[^a-z0-9_-]'),
    CHECK (kind IN ('credential','proof','transfer','receipt','event','policy','revocation',
                    'issuance-root','issuer-root','sanctions-root','idempotency'))
);
CREATE TABLE pilot_consumptions (
    tenant_id TEXT NOT NULL,
    nullifier TEXT NOT NULL CHECK (nullifier ~ '^[0-9a-f]{64}$' AND length(nullifier)=64),
    proof_kind TEXT NOT NULL DEFAULT 'proof' CHECK (proof_kind='proof'),
    proof_id TEXT NOT NULL,
    proof_revision BIGINT NOT NULL DEFAULT 1 CHECK (proof_revision=1),
    PRIMARY KEY (tenant_id, nullifier),
    FOREIGN KEY (tenant_id, proof_kind, proof_id, proof_revision)
        REFERENCES pilot_records(tenant_id, kind, record_id, revision)
);
"""

ROOT_SOURCE_MIGRATION = """
ALTER TABLE pilot_records DROP CONSTRAINT pilot_records_kind_check;
ALTER TABLE pilot_records ADD CONSTRAINT pilot_records_kind_check
CHECK (kind IN ('credential','proof','transfer','receipt','event','policy','revocation',
               'issuance-root','issuer-root','sanctions-root','idempotency','root-source'));
"""


EVENT_INDEX_MIGRATION = """
CREATE TABLE pilot_event_index (
    tenant_id TEXT NOT NULL,
    record_id TEXT NOT NULL CHECK (record_id ~ '^[0-9a-f]{64}$' AND length(record_id)=64),
    scope_digest TEXT NOT NULL CHECK (scope_digest ~ '^[0-9a-f]{64}$' AND length(scope_digest)=64),
    stream_digest TEXT NOT NULL CHECK (stream_digest ~ '^[0-9a-f]{64}$' AND length(stream_digest)=64),
    source_sequence BIGINT NOT NULL CHECK (source_sequence BETWEEN 1 AND 9007199254740991),
    kind TEXT NOT NULL DEFAULT 'event' CHECK (kind='event'),
    revision BIGINT NOT NULL DEFAULT 1 CHECK (revision=1),
    PRIMARY KEY (tenant_id, record_id),
    UNIQUE (tenant_id, stream_digest, source_sequence),
    FOREIGN KEY (tenant_id, kind, record_id, revision)
        REFERENCES pilot_records(tenant_id, kind, record_id, revision)
);
CREATE INDEX pilot_events_by_scope ON pilot_event_index (tenant_id, scope_digest, record_id);
"""


PROVIDER_EVIDENCE_MIGRATION = """
ALTER TABLE pilot_records DROP CONSTRAINT pilot_records_kind_check;
ALTER TABLE pilot_records ADD CONSTRAINT pilot_records_kind_check
CHECK (kind IN ('credential','proof','transfer','receipt','event','policy','revocation',
               'issuance-root','issuer-root','sanctions-root','idempotency','root-source','provider-evidence'));
"""


FACT_EVIDENCE_MIGRATION = """
ALTER TABLE pilot_records DROP CONSTRAINT pilot_records_kind_check;
ALTER TABLE pilot_records ADD CONSTRAINT pilot_records_kind_check
CHECK (kind IN ('credential','proof','transfer','receipt','event','policy','revocation',
               'issuance-root','issuer-root','sanctions-root','idempotency','root-source',
               'provider-evidence','fact-evidence'));
"""


POLICY_ACTIVATION_MIGRATION = """
ALTER TABLE pilot_records DROP CONSTRAINT pilot_records_kind_check;
ALTER TABLE pilot_records ADD CONSTRAINT pilot_records_kind_check
CHECK (kind IN ('credential','proof','transfer','receipt','event','policy','revocation',
               'issuance-root','issuer-root','sanctions-root','idempotency','root-source',
               'provider-evidence','fact-evidence','policy-activation'));
"""

AUTHORIZATION_EVIDENCE_MIGRATION = """
ALTER TABLE pilot_records DROP CONSTRAINT pilot_records_kind_check;
ALTER TABLE pilot_records ADD CONSTRAINT pilot_records_kind_check
CHECK (kind IN ('credential','proof','transfer','receipt','event','policy','revocation',
               'issuance-root','issuer-root','sanctions-root','idempotency','root-source',
               'provider-evidence','fact-evidence','policy-activation','authorization-evidence'));
"""


OBSERVATION_MIGRATION = """
ALTER TABLE pilot_records DROP CONSTRAINT pilot_records_kind_check;
ALTER TABLE pilot_records ADD CONSTRAINT pilot_records_kind_check
CHECK (kind IN ('credential','proof','transfer','receipt','event','policy','revocation',
               'issuance-root','issuer-root','sanctions-root','idempotency','root-source',
               'provider-evidence','fact-evidence','policy-activation','authorization-evidence','observation'));
"""


PUBLICATION_JOURNAL_MIGRATION = """
CREATE TABLE pilot_publications (
    tenant_id TEXT NOT NULL,
    intent_id TEXT NOT NULL CHECK (intent_id ~ '^[0-9a-f]{64}$' AND length(intent_id)=64),
    receipt_id TEXT NOT NULL,
    receipt_kind TEXT NOT NULL DEFAULT 'receipt' CHECK (receipt_kind='receipt'),
    receipt_revision BIGINT NOT NULL DEFAULT 1 CHECK (receipt_revision=1),
    phase TEXT NOT NULL CHECK (phase IN ('publish','mirror')),
    chain_id BIGINT NOT NULL CHECK (chain_id BETWEEN 1 AND 9007199254740991),
    sender TEXT NOT NULL CHECK (sender ~ '^0x[0-9a-f]{40}$' AND length(sender)=42),
    nonce BIGINT NOT NULL CHECK (nonce BETWEEN 0 AND 9007199254740991),
    broadcast_claimed BOOLEAN NOT NULL DEFAULT false,
    key_id TEXT NOT NULL,
    content_tag TEXT NOT NULL,
    cipher_nonce BYTEA NOT NULL CHECK (octet_length(cipher_nonce)=12),
    ciphertext BYTEA NOT NULL CHECK (octet_length(ciphertext) BETWEEN 16 AND 65552),
    PRIMARY KEY (tenant_id,intent_id),
    UNIQUE (chain_id,sender,nonce),
    UNIQUE (tenant_id,receipt_id,phase),
    FOREIGN KEY (tenant_id,receipt_kind,receipt_id,receipt_revision)
        REFERENCES pilot_records(tenant_id,kind,record_id,revision)
);
"""


PUBLICATION_HISTORY_MIGRATION = """
CREATE TABLE pilot_publication_observations (
    tenant_id TEXT NOT NULL,
    intent_id TEXT NOT NULL,
    sequence BIGINT NOT NULL CHECK (sequence BETWEEN 1 AND 9007199254740991),
    observation_id TEXT NOT NULL CHECK (observation_id ~ '^[0-9a-f]{64}$' AND length(observation_id)=64),
    previous_observation_id TEXT,
    key_id TEXT NOT NULL,
    content_tag TEXT NOT NULL,
    cipher_nonce BYTEA NOT NULL CHECK (octet_length(cipher_nonce)=12),
    ciphertext BYTEA NOT NULL CHECK (octet_length(ciphertext) BETWEEN 16 AND 65552),
    PRIMARY KEY (tenant_id,intent_id,sequence),
    UNIQUE (tenant_id,intent_id,observation_id),
    FOREIGN KEY (tenant_id,intent_id) REFERENCES pilot_publications(tenant_id,intent_id),
    FOREIGN KEY (tenant_id,intent_id,previous_observation_id)
        REFERENCES pilot_publication_observations(tenant_id,intent_id,observation_id)
);
"""


PUBLICATION_ATTEMPTS_MIGRATION = """
ALTER TABLE pilot_publications ADD COLUMN broadcast_attempts INTEGER NOT NULL DEFAULT 0;
UPDATE pilot_publications SET broadcast_attempts=1 WHERE broadcast_claimed;
ALTER TABLE pilot_publications ADD CONSTRAINT pilot_publication_attempt_bounds
    CHECK (broadcast_attempts BETWEEN 0 AND 3 AND broadcast_claimed=(broadcast_attempts>0));
"""


WALLET_OWNERSHIP_MIGRATION = """
ALTER TABLE pilot_records DROP CONSTRAINT pilot_records_kind_check;
ALTER TABLE pilot_records ADD CONSTRAINT pilot_records_kind_check
CHECK (kind IN ('credential','proof','transfer','receipt','event','policy','revocation',
               'issuance-root','issuer-root','sanctions-root','idempotency','root-source',
               'provider-evidence','fact-evidence','policy-activation','authorization-evidence','observation',
               'wallet-challenge','wallet-challenge-slot','wallet-quota','wallet-attestation',
               'wallet-extension','wallet-revocation'));
"""

WALLET_DELEGATION_LOG_MIGRATION = """
ALTER TABLE pilot_records DROP CONSTRAINT pilot_records_kind_check;
ALTER TABLE pilot_records ADD CONSTRAINT pilot_records_kind_check
CHECK (kind IN ('credential','proof','transfer','receipt','event','policy','revocation',
               'issuance-root','issuer-root','sanctions-root','idempotency','root-source',
               'provider-evidence','fact-evidence','policy-activation','authorization-evidence','observation',
               'wallet-challenge','wallet-challenge-slot','wallet-quota','wallet-attestation',
               'wallet-extension','wallet-revocation','enrollment-inventory','wallet-delegation-log'));
"""

DYNAMIC_RUNTIME_MIGRATION = """
ALTER TABLE pilot_records DROP CONSTRAINT pilot_records_kind_check;
ALTER TABLE pilot_records ADD CONSTRAINT pilot_records_kind_check
CHECK (kind IN ('credential','proof','transfer','receipt','event','policy','revocation',
               'issuance-root','issuer-root','sanctions-root','idempotency','root-source',
               'provider-evidence','fact-evidence','policy-activation','authorization-evidence','observation',
               'wallet-challenge','wallet-challenge-slot','wallet-quota','wallet-attestation',
               'wallet-extension','wallet-revocation','enrollment-inventory','wallet-delegation-log',
               'trust-profile','transfer-session'));
"""


# One authorization per transfer per tenant. The nullifier is unique per holder
# secret and transfer scope, so a subject with two enrolled credentials (two holder
# secrets) would otherwise obtain two distinct nullifiers -- and two ALLOW receipts --
# for the same transfer. Because transfer digests live inside encrypted proof records,
# SQL migration creates the empty table and new authorizations fail closed until
# TransferConsumptionBackfillService.backfill_page() validates and indexes every
# pre-upgrade pilot_consumptions row.
PILOT_TRANSFER_CONSUMPTIONS_MIGRATION = """
CREATE TABLE IF NOT EXISTS pilot_transfer_consumptions (
    tenant_id TEXT NOT NULL,
    transfer_digest TEXT NOT NULL CHECK (transfer_digest ~ '^[0-9a-f]{64}$' AND length(transfer_digest)=64),
    nullifier TEXT NOT NULL,
    PRIMARY KEY (tenant_id, transfer_digest),
    UNIQUE (tenant_id, nullifier),
    FOREIGN KEY (tenant_id, nullifier) REFERENCES pilot_consumptions(tenant_id, nullifier)
);
"""


ROOT_QUORUM_MIGRATION = """
ALTER TABLE pilot_records DROP CONSTRAINT pilot_records_kind_check;
ALTER TABLE pilot_records ADD CONSTRAINT pilot_records_kind_check
CHECK (kind IN ('credential','proof','transfer','receipt','event','policy','revocation',
               'issuance-root','issuer-root','sanctions-root','idempotency','root-source',
               'provider-evidence','fact-evidence','policy-activation','authorization-evidence','observation',
               'wallet-challenge','wallet-challenge-slot','wallet-quota','wallet-attestation',
               'wallet-extension','wallet-revocation','enrollment-inventory','wallet-delegation-log',
               'trust-profile','transfer-session','root-quorum','root-quorum-halt'));
"""

BILATERAL_INTENT_MIGRATION = """
ALTER TABLE pilot_records DROP CONSTRAINT pilot_records_kind_check;
ALTER TABLE pilot_records ADD CONSTRAINT pilot_records_kind_check
CHECK (kind IN ('credential','proof','transfer','receipt','event','bilateral-intent','policy','revocation',
               'issuance-root','issuer-root','sanctions-root','idempotency','root-source',
               'provider-evidence','fact-evidence','policy-activation','authorization-evidence','observation',
               'wallet-challenge','wallet-challenge-slot','wallet-quota','wallet-attestation',
               'wallet-extension','wallet-revocation','enrollment-inventory','wallet-delegation-log',
               'trust-profile','transfer-session','root-quorum','root-quorum-halt'));
"""

# Audited abandonment for expired, unbroadcast publication intents (broadcast_attempts = 0):
# releases active nonce/phase slots via partial unique indexes while retaining abandoned rows.
PUBLICATION_ABANDONMENT_MIGRATION = """
ALTER TABLE pilot_publications
    ADD COLUMN IF NOT EXISTS abandoned_at BIGINT
        CHECK (abandoned_at IS NULL OR abandoned_at BETWEEN 0 AND 9007199254740991),
    ADD COLUMN IF NOT EXISTS abandoned_reason TEXT
        CHECK (
            abandoned_reason IS NULL
            OR (length(abandoned_reason) BETWEEN 1 AND 256 AND abandoned_reason ~ '^[ -~]+$')
        );
ALTER TABLE pilot_publications DROP CONSTRAINT IF EXISTS pilot_publication_abandon_unbroadcast;
ALTER TABLE pilot_publications
    ADD CONSTRAINT pilot_publication_abandon_unbroadcast
    CHECK (
        abandoned_at IS NULL
        OR (
            NOT broadcast_claimed
            AND broadcast_attempts = 0
            AND abandoned_reason IS NOT NULL
        )
    );
ALTER TABLE pilot_publications DROP CONSTRAINT IF EXISTS pilot_publications_chain_id_sender_nonce_key;
ALTER TABLE pilot_publications DROP CONSTRAINT IF EXISTS pilot_publications_tenant_id_receipt_id_phase_key;
CREATE UNIQUE INDEX IF NOT EXISTS pilot_publications_active_nonce_idx
    ON pilot_publications (chain_id, sender, nonce) WHERE abandoned_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS pilot_publications_active_phase_idx
    ON pilot_publications (tenant_id, receipt_id, phase) WHERE abandoned_at IS NULL;
"""

# Allow unsequenced timestamped webhook feeds (e.g. Fireblocks) to retain multiple distinct
# events in the same millisecond without colliding, while keeping strict sequence uniqueness
# for explicitly sequenced providers (internal, custody, bilateral).
EVENT_INDEX_UNSEQUENCED_MIGRATION = """
ALTER TABLE pilot_event_index
    ADD COLUMN IF NOT EXISTS allow_equal_sequence BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE pilot_event_index DROP CONSTRAINT IF EXISTS pilot_event_index_tenant_id_stream_digest_source_sequence_key;
CREATE UNIQUE INDEX IF NOT EXISTS pilot_event_index_unique_seq_idx
    ON pilot_event_index (tenant_id, stream_digest, source_sequence) WHERE NOT allow_equal_sequence;
"""

# Forward migration binding every newly abandoned publication intent to a retained
# chain-absence observation row via foreign key (compatible with DBs upgraded from v39).
PUBLICATION_ABANDONMENT_OBSERVATION_MIGRATION = """
ALTER TABLE pilot_publications
    ADD COLUMN IF NOT EXISTS abandoned_observation_id TEXT
        CHECK (
            abandoned_observation_id IS NULL
            OR (abandoned_observation_id ~ '^[0-9a-f]{64}$' AND length(abandoned_observation_id) = 64)
        );
ALTER TABLE pilot_publications DROP CONSTRAINT IF EXISTS pilot_publication_abandon_unbroadcast;
ALTER TABLE pilot_publications
    ADD CONSTRAINT pilot_publication_abandon_unbroadcast
    CHECK (
        abandoned_at IS NULL
        OR (
            NOT broadcast_claimed
            AND broadcast_attempts = 0
            AND abandoned_reason IS NOT NULL
            AND abandoned_observation_id IS NOT NULL
        )
    ) NOT VALID;
ALTER TABLE pilot_publications DROP CONSTRAINT IF EXISTS pilot_publication_abandon_observation_fk;
ALTER TABLE pilot_publications
    ADD CONSTRAINT pilot_publication_abandon_observation_fk
    FOREIGN KEY (tenant_id, intent_id, abandoned_observation_id)
    REFERENCES pilot_publication_observations(tenant_id, intent_id, observation_id);
"""

# Byte-order ("C" collation) indexes so keyset scans and enrollment-inventory checks
# remain index-backed and deterministic on databases using non-C/ICU default collations.
PILOT_COLLATION_INDEX_MIGRATION = """
CREATE INDEX IF NOT EXISTS pilot_records_tenant_kind_id_c_idx
    ON pilot_records (tenant_id, kind, record_id COLLATE "C");
CREATE INDEX IF NOT EXISTS pilot_enrollment_index_tenant_scope_c_idx
    ON pilot_enrollment_index (tenant_id, scope_digest COLLATE "C", record_id COLLATE "C");
CREATE INDEX IF NOT EXISTS pilot_event_index_tenant_scope_c_idx
    ON pilot_event_index (tenant_id, scope_digest COLLATE "C", record_id COLLATE "C");
CREATE INDEX IF NOT EXISTS pilot_consumptions_tenant_nullifier_c_idx
    ON pilot_consumptions (tenant_id, nullifier COLLATE "C");
"""

# Rolling-upgrade compatibility for pre-v19 writers that only set broadcast_claimed=true
# without writing broadcast_attempts: promote initial legacy claims to broadcast_attempts=1
# before pilot_publication_attempt_bounds CHECK runs.
PUBLICATION_ATTEMPTS_COMPAT_MIGRATION = """
CREATE OR REPLACE FUNCTION sync_pilot_publication_legacy_broadcast_claim()
RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.broadcast_claimed AND NEW.broadcast_attempts = 0 THEN
            NEW.broadcast_attempts := 1;
        END IF;
    ELSIF TG_OP = 'UPDATE' THEN
        IF NEW.broadcast_claimed AND NOT OLD.broadcast_claimed
           AND OLD.broadcast_attempts = 0 AND NEW.broadcast_attempts = 0 THEN
            NEW.broadcast_attempts := 1;
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS pilot_publications_legacy_claim_compat ON pilot_publications;
CREATE TRIGGER pilot_publications_legacy_claim_compat
BEFORE INSERT OR UPDATE ON pilot_publications
FOR EACH ROW
EXECUTE FUNCTION sync_pilot_publication_legacy_broadcast_claim();
"""

# Forward migration enforcing monotonic broadcast_attempts and preventing unclaiming
# on pilot_publications (compatible with DBs that already applied migration 42).
PUBLICATION_ATTEMPTS_MONOTONIC_MIGRATION = """
CREATE OR REPLACE FUNCTION sync_pilot_publication_legacy_broadcast_claim()
RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.broadcast_claimed AND NEW.broadcast_attempts = 0 THEN
            NEW.broadcast_attempts := 1;
        END IF;
    ELSIF TG_OP = 'UPDATE' THEN
        IF NEW.broadcast_claimed AND NOT OLD.broadcast_claimed
           AND OLD.broadcast_attempts = 0 AND NEW.broadcast_attempts = 0 THEN
            NEW.broadcast_attempts := 1;
        END IF;
        IF NEW.broadcast_attempts < OLD.broadcast_attempts
           OR (OLD.broadcast_claimed AND NOT NEW.broadcast_claimed) THEN
            RAISE EXCEPTION 'pilot_publications broadcast attempts cannot decrease or be unclaimed'
                USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
"""
