/** Pure WebCrypto offline verifier for FATF supervisor evidence packs (`clearproof-supervisor-evidence-pack-v1`). */
import {
  HEX32_RE,
  canonicalJsonString,
  concatBytes,
  containsForbiddenKeys,
  encoder,
  hexToBytes,
  isPlainObject,
  isSafeNonNegativeInt,
  sha256Hex,
  verifyEd25519WebCrypto,
} from './primitives';

export const GENESIS_WORM_HASH = '0'.repeat(64);

const SYSTEM_WORM_EVENT_TYPES = new Set([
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

function isReservedSystemEventType(eventType: string): boolean {
  return SYSTEM_WORM_EVENT_TYPES.has(eventType.replace(/-/g, '_'));
}

export interface BrowserSupervisorVerifyResult {
  valid: boolean;
  entry_count: number;
  tenant_id: string | null;
  checkpoint_key_id: string | null;
  reasons: string[];
  elapsed_ms: number;
}

/**
 * Pure WebCrypto offline verifier for `clearproof-supervisor-evidence-pack-v1`.
 * Checks SHA-256 checksums, BSA § 5318(g)(2) redaction, hash-chain continuity, and Ed25519 checkpoint signature.
 */
export async function verifySupervisorPackInBrowser(
  packJson: string,
  publicKeyHex: string,
): Promise<BrowserSupervisorVerifyResult> {
  const started = performance.now();
  const finish = (
    valid: boolean,
    reasons: string[],
    entryCount: number,
    tenantId: string | null,
    checkpointKeyId: string | null,
  ): BrowserSupervisorVerifyResult => ({
    valid,
    entry_count: entryCount,
    tenant_id: tenantId,
    checkpoint_key_id: checkpointKeyId,
    reasons,
    elapsed_ms: Math.max(0, Math.round(performance.now() - started)),
  });

  let pack: unknown;
  try {
    pack = JSON.parse(packJson);
  } catch {
    return finish(false, ['invalid_json'], 0, null, null);
  }
  if (!isPlainObject(pack) || pack.schema_version !== 'clearproof-supervisor-evidence-pack-v1') {
    return finish(false, ['invalid_schema'], 0, null, null);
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
    !isSafeNonNegativeInt(exportedAt) ||
    !isPlainObject(supervisionSummary)
  ) {
    return finish(false, ['malformed_pack'], 0, null, null);
  }

  const reasons: string[] = [];
  const entriesSha = await sha256Hex(concatBytes(encoder.encode(canonicalJsonString(entries))));
  if (entriesSha !== checksums.entries_sha256) reasons.push('entries_checksum_mismatch');
  const csvSha = await sha256Hex(concatBytes(encoder.encode(csv)));
  if (csvSha !== checksums.csv_sha256) reasons.push('csv_checksum_mismatch');
  if (containsForbiddenKeys(entries) || containsForbiddenKeys(supervisionSummary)) {
    reasons.push('forbidden_sar_or_pii_key_present');
  }

  const keyId = typeof checkpoint.key_id === 'string' ? checkpoint.key_id : null;
  const expectedKeyId = HEX32_RE.test(publicKeyHex)
    ? await sha256Hex(concatBytes(encoder.encode('clearproof/worm-checkpoint-key/v1\0'), hexToBytes(publicKeyHex)))
    : null;
  if (
    expectedKeyId === null ||
    keyId !== expectedKeyId ||
    typeof checkpoint.signature !== 'string' ||
    checkpoint.schema_version !== 'clearproof-worm-checkpoint-v1'
  ) {
    reasons.push('invalid_checkpoint_signature');
  } else {
    const unsigned = {
      schema_version: checkpoint.schema_version,
      tenant_id: checkpoint.tenant_id,
      from_sequence: checkpoint.from_sequence,
      to_sequence: checkpoint.to_sequence,
      entry_count: checkpoint.entry_count,
      head_hash: checkpoint.head_hash,
      signed_at: checkpoint.signed_at,
      key_id: checkpoint.key_id,
    };
    const msg = concatBytes(encoder.encode('clearproof/worm-checkpoint/v1\0'), encoder.encode(canonicalJsonString(unsigned)));
    if (!(await verifyEd25519WebCrypto(publicKeyHex, msg, checkpoint.signature))) {
      reasons.push('invalid_checkpoint_signature');
    }
  }
  if (checkpoint.tenant_id !== tenantId) reasons.push('checkpoint_tenant_mismatch');

  if (expectedKeyId === null || keyId !== expectedKeyId || typeof packSignature !== 'string') {
    reasons.push('invalid_pack_signature');
  } else {
    const manifest = {
      schema_version: 'clearproof-supervisor-evidence-pack-v1',
      tenant_id: tenantId,
      exported_at: exportedAt,
      key_id: keyId,
      from_sequence: checkpoint.from_sequence,
      to_sequence: checkpoint.to_sequence,
      entry_count: checkpoint.entry_count,
      head_hash: checkpoint.head_hash,
      entries_sha256: entriesSha,
      csv_sha256: csvSha,
      supervision_summary: supervisionSummary,
    };
    const manifestMsg = concatBytes(
      encoder.encode('clearproof/supervisor-pack/v1\0'),
      encoder.encode(canonicalJsonString(manifest)),
    );
    if (!(await verifyEd25519WebCrypto(publicKeyHex, manifestMsg, packSignature))) {
      reasons.push('invalid_pack_signature');
    }
  }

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
      const entryMsg = concatBytes(
        encoder.encode('clearproof/worm-audit-entry/v1\0'),
        encoder.encode(
          canonicalJsonString({
            tenant_id: tenantId,
            sequence: rawEntry.sequence,
            prev_hash: rawEntry.prev_hash,
            event_type: rawEntry.event_type,
            actor_id: rawEntry.actor_id,
            transfer_ref: rawEntry.transfer_ref,
            occurred_at: rawEntry.occurred_at,
            metadata: rawEntry.metadata,
          }),
        ),
      );
      if ((await sha256Hex(entryMsg)) !== rawEntry.entry_hash) {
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
  return finish(reasons.length === 0, reasons, entries.length, tenantId, keyId);
}
