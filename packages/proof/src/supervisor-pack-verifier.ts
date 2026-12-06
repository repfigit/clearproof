/** Pure-TypeScript offline verifier for FATF supervisor evidence packs and WORM checkpoints. */
import { createHash } from 'node:crypto';
import { canonicalBytes, recordDigest } from './canonical.js';
import {
  HEX32_RE,
  type OfflineVerificationResult,
  derivedKeyId,
  isNonNegativeSafeInt,
  isPlainObject,
  isPositiveSafeInt,
  verifyEd25519Hex,
} from './verifier-primitives.js';

export const GENESIS_WORM_HASH = '0'.repeat(64);

/** BSA § 5318(g)(2) anti-tipping-off and raw-PII keys strictly forbidden in external supervisor packs. */
export const FORBIDDEN_SUPERVISOR_KEYS: ReadonlySet<string> = new Set([
  'sar_review_flag',
  'sar_risk_score',
  'sar_reasons',
  'sar_filed',
  'sar_advisory',
  'raw_pii',
  'originator_name',
  'beneficiary_name',
  'originator_address',
  'beneficiary_address',
]);

/** Privileged system WORM event types reserved for internal service transactions (never caller-authored). */
export const SYSTEM_WORM_EVENT_TYPES: ReadonlySet<string> = new Set([
  'api_key_created',
  'api_key_revoked',
  'api_key_rotated',
  'authorization_consumed',
  'credential_enrolled',
  'credential_revoked',
  'policy_activated',
  'root_quorum_disagreement_halt',
  'root_quorum_halt_cleared',
  'root_quorum_published',
  'sanctions_rescreen_completed',
  'transfer_event_ingested',
  'wallet_ownership_revoked',
  'wallet_ownership_verified',
]);

export function isReservedSystemEventType(eventType: string): boolean {
  return SYSTEM_WORM_EVENT_TYPES.has(eventType.replace(/-/g, '_'));
}

export interface WormAuditEntryHashInput {
  tenant_id: string;
  sequence: number;
  prev_hash: string;
  event_type: string;
  actor_id: string;
  transfer_ref: string;
  occurred_at: number;
  metadata: Record<string, unknown>;
}

/** Derive the canonical 64-hex WORM checkpoint key ID from a raw 32-byte Ed25519 public key (hex). */
export function wormCheckpointKeyId(publicKeyHex: string): string {
  return derivedKeyId('clearproof/worm-checkpoint-key/v1', publicKeyHex);
}

/** Compute the domain-separated SHA-256 hash of a WORM audit entry (byte-for-byte identical to Python). */
export function computeWormEntryHash(entry: WormAuditEntryHashInput): string {
  return recordDigest('clearproof/worm-audit-entry/v1', {
    tenant_id: entry.tenant_id,
    sequence: entry.sequence,
    prev_hash: entry.prev_hash,
    event_type: entry.event_type,
    actor_id: entry.actor_id,
    transfer_ref: entry.transfer_ref,
    occurred_at: entry.occurred_at,
    metadata: entry.metadata,
  });
}

/** Recursively check whether a JSON structure contains any BSA § 5318(g)(2) SAR or raw-PII keys. */
export function containsForbiddenSupervisorKeys(value: unknown): boolean {
  if (Array.isArray(value)) return value.some(containsForbiddenSupervisorKeys);
  if (isPlainObject(value)) {
    for (const [key, item] of Object.entries(value)) {
      if (FORBIDDEN_SUPERVISOR_KEYS.has(key) || containsForbiddenSupervisorKeys(item)) return true;
    }
  }
  return false;
}

/** Verify a signed WORM audit checkpoint offline against an Ed25519 public key (64 lowercase hex). */
export function verifyWormCheckpointOffline(checkpoint: unknown, publicKeyHex: string): boolean {
  if (!isPlainObject(checkpoint) || !HEX32_RE.test(publicKeyHex)) return false;
  if (
    checkpoint.schema_version !== 'clearproof-worm-checkpoint-v1' ||
    typeof checkpoint.tenant_id !== 'string' ||
    checkpoint.tenant_id.length === 0 ||
    !isPositiveSafeInt(checkpoint.from_sequence) ||
    !isPositiveSafeInt(checkpoint.to_sequence) ||
    !isPositiveSafeInt(checkpoint.entry_count) ||
    typeof checkpoint.head_hash !== 'string' ||
    !HEX32_RE.test(checkpoint.head_hash) ||
    !isNonNegativeSafeInt(checkpoint.signed_at) ||
    typeof checkpoint.key_id !== 'string' ||
    typeof checkpoint.signature !== 'string'
  ) {
    return false;
  }
  if (checkpoint.key_id !== wormCheckpointKeyId(publicKeyHex)) return false;
  const unsigned: Record<string, unknown> = {
    schema_version: checkpoint.schema_version,
    tenant_id: checkpoint.tenant_id,
    from_sequence: checkpoint.from_sequence,
    to_sequence: checkpoint.to_sequence,
    entry_count: checkpoint.entry_count,
    head_hash: checkpoint.head_hash,
    signed_at: checkpoint.signed_at,
    key_id: checkpoint.key_id,
  };
  const message = Buffer.concat([Buffer.from('clearproof/worm-checkpoint/v1\0', 'ascii'), canonicalBytes(unsigned)]);
  return verifyEd25519Hex(publicKeyHex, message, checkpoint.signature);
}

/**
 * Verify a FATF Supervision evidence pack (`clearproof-supervisor-evidence-pack-v1`) completely offline
 * in pure Node/TypeScript (checksums, BSA § 5318(g)(2) SAR redaction, hash chain, and Ed25519 checkpoint).
 */
export function verifySupervisorPackOffline(pack: unknown, publicKeyHex: string): OfflineVerificationResult {
  if (!isPlainObject(pack) || pack.schema_version !== 'clearproof-supervisor-evidence-pack-v1') {
    return { valid: false, reasons: ['invalid_schema'] };
  }
  const {
    entries,
    csv,
    checksums,
    checkpoint,
    tenant_id: tenantId,
    exported_at: exportedAt,
    supervision_summary: supervisionSummary,
    pack_signature: packSignature,
  } = pack;
  if (
    !Array.isArray(entries) ||
    entries.length === 0 ||
    typeof csv !== 'string' ||
    !isPlainObject(checksums) ||
    !isPlainObject(checkpoint) ||
    typeof tenantId !== 'string' ||
    tenantId.length === 0 ||
    !isNonNegativeSafeInt(exportedAt) ||
    !isPlainObject(supervisionSummary)
  ) {
    return { valid: false, reasons: ['malformed_pack'] };
  }

  const reasons: string[] = [];
  let computedEntriesSha = '';
  try {
    computedEntriesSha = createHash('sha256').update(canonicalBytes(entries)).digest('hex');
  } catch {
    computedEntriesSha = '';
  }
  if (computedEntriesSha !== checksums.entries_sha256) reasons.push('entries_checksum_mismatch');

  const computedCsvSha = createHash('sha256').update(Buffer.from(csv, 'utf8')).digest('hex');
  if (computedCsvSha !== checksums.csv_sha256) reasons.push('csv_checksum_mismatch');

  if (containsForbiddenSupervisorKeys(entries) || containsForbiddenSupervisorKeys(supervisionSummary)) {
    reasons.push('forbidden_sar_or_pii_key_present');
  }

  const checkpointValid = verifyWormCheckpointOffline(checkpoint, publicKeyHex);
  if (!checkpointValid) reasons.push('invalid_checkpoint_signature');
  if (checkpoint.tenant_id !== tenantId) reasons.push('checkpoint_tenant_mismatch');

  let packSignatureValid = false;
  if (
    typeof packSignature === 'string' &&
    HEX32_RE.test(publicKeyHex) &&
    typeof checkpoint.key_id === 'string' &&
    checkpoint.key_id === wormCheckpointKeyId(publicKeyHex) &&
    computedEntriesSha.length === 64
  ) {
    try {
      const manifest = {
        schema_version: 'clearproof-supervisor-evidence-pack-v1',
        tenant_id: tenantId,
        exported_at: exportedAt,
        key_id: checkpoint.key_id,
        from_sequence: checkpoint.from_sequence,
        to_sequence: checkpoint.to_sequence,
        entry_count: checkpoint.entry_count,
        head_hash: checkpoint.head_hash,
        entries_sha256: computedEntriesSha,
        csv_sha256: computedCsvSha,
        supervision_summary: supervisionSummary,
      };
      const manifestMsg = Buffer.concat([
        Buffer.from('clearproof/supervisor-pack/v1\0', 'ascii'),
        canonicalBytes(manifest),
      ]);
      packSignatureValid = verifyEd25519Hex(publicKeyHex, manifestMsg, packSignature);
    } catch {
      packSignatureValid = false;
    }
  }
  if (!packSignatureValid) reasons.push('invalid_pack_signature');

  let expectedPrev = GENESIS_WORM_HASH;
  let expectedSeq = 1;
  for (const rawEntry of entries) {
    if (
      !isPlainObject(rawEntry) ||
      rawEntry.sequence !== expectedSeq ||
      rawEntry.prev_hash !== expectedPrev ||
      typeof rawEntry.entry_hash !== 'string'
    ) {
      reasons.push('broken_hash_chain');
      break;
    }
    if (
      rawEntry.entry_origin === 'caller' &&
      typeof rawEntry.event_type === 'string' &&
      isReservedSystemEventType(rawEntry.event_type)
    ) {
      reasons.push('spoofed_system_event_type');
      break;
    }
    if (!rawEntry.metadata_redacted) {
      if (
        typeof rawEntry.event_type !== 'string' ||
        typeof rawEntry.actor_id !== 'string' ||
        typeof rawEntry.transfer_ref !== 'string' ||
        !isNonNegativeSafeInt(rawEntry.occurred_at) ||
        !isPlainObject(rawEntry.metadata)
      ) {
        reasons.push('entry_hash_mismatch');
        break;
      }
      let recomputed = '';
      try {
        recomputed = computeWormEntryHash({
          tenant_id: tenantId,
          sequence: rawEntry.sequence,
          prev_hash: rawEntry.prev_hash,
          event_type: rawEntry.event_type,
          actor_id: rawEntry.actor_id,
          transfer_ref: rawEntry.transfer_ref,
          occurred_at: rawEntry.occurred_at,
          metadata: rawEntry.metadata,
        });
      } catch {
        recomputed = '';
      }
      if (recomputed !== rawEntry.entry_hash) {
        reasons.push('entry_hash_mismatch');
        break;
      }
    }
    expectedPrev = rawEntry.entry_hash;
    expectedSeq += 1;
  }

  // The signed checkpoint must cover exactly the exported entries (1..N). Without
  // this, a fabricated or truncated chain of a different length would verify.
  if (
    checkpoint.from_sequence !== 1 ||
    checkpoint.entry_count !== entries.length ||
    checkpoint.to_sequence !== entries.length
  ) {
    reasons.push('checkpoint_range_mismatch');
  }
  if (expectedPrev !== checkpoint.head_hash) {
    reasons.push('head_hash_mismatch');
  }

  return { valid: reasons.length === 0, reasons };
}
