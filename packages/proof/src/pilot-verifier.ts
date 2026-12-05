/** Pure-TypeScript offline verifiers for pilot-transfer-v3 proofs, FATF supervisor packs, and TRP-v3 bilateral messages. */
import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';
import * as snarkjs from 'snarkjs';
import { canonicalBytes, recordDigest } from './canonical.js';
import { isFieldElementArray } from './field.js';
import {
  PILOT_PUBLIC_SIGNAL_COUNT,
  PILOT_SIGNAL_INDICES,
  PROFILE,
  PROOF_LIFETIME_SECONDS,
} from './generated-signals.js';

const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const HEX32_RE = /^[0-9a-f]{64}$/;
const HEX64_RE = /^[0-9a-f]{128}$/;
const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);
const MAX_ADDRESS_BIGINT = 1n << 160n;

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

export interface PilotPublicSignals {
  projectionCommitment: string;
  authorizedIssuerRoot: string;
  sanctionsRoot: string;
  authorizationNullifier: string;
  evaluatedAt: number;
  proofExpiresAt: number;
  domainChainId: number;
  domainRegistry: string;
}

/**
 * Fail-closed verification context for {@link verifyPilotProof}. `now`, `expectedChainId` and
 * `expectedRegistry` are required: the domain signals have no in-circuit constraint, so a verifier
 * that skips them accepts cross-chain or cross-registry replays. Missing values are reported as
 * `missing_now`, `missing_expected_chain_id` and `missing_expected_registry` (never silently skipped).
 */
export interface PilotVerifyOptions {
  /** Verifier clock in Unix seconds. Required. */
  now: number;
  /** EVM chain id the proof must be bound to (`domain_chain_id`). Required. */
  expectedChainId: number;
  /** `PilotCurrentRegistry` address the proof must be bound to (`domain_registry`). Required. */
  expectedRegistry: string;
  /**
   * Recommended pin: SHA-256 (lowercase hex) of the canonical JSON encoding of the trusted
   * verification key, as computed by {@link pilotVerificationKeySha256}. A mismatch is rejected with
   * `vkey_mismatch` before the pairing check runs. Without a pin, any well-formed 8-input BN254 key
   * is accepted, so the caller must obtain the key from a trusted source.
   */
  expectedVkeySha256?: string;
  expectedSanctionsRoot?: string;
  expectedAuthorizedIssuerRoot?: string;
  expectedProjectionCommitment?: string;
}

export interface PilotVerifyResult {
  valid: boolean;
  proofValid: boolean;
  profile: typeof PROFILE;
  signals: PilotPublicSignals | null;
  rejectionReasons: string[];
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

export interface OfflineVerificationResult {
  valid: boolean;
  reasons: string[];
}

export interface BilateralRequestVerifyOptions {
  expectedSenderDid?: string;
  expectedRecipientDid?: string;
  now?: number;
}

export interface BilateralResponseVerifyOptions {
  expectedRequestId?: string;
  expectedReceiptId?: string;
  expectedResponderDid?: string;
  now?: number;
}

export interface OfflineRootQuorumResult {
  valid: boolean;
  validSigners: number;
  threshold: number;
  root: string | null;
  reasons: string[];
}

export interface OfflineRootQuorumReconcileResult {
  valid: boolean;
  root: string | null;
  conflictingRoots: string[];
  reasons: string[];
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && Object.getPrototypeOf(value) === Object.prototype;
}

function isNonNegativeSafeInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function isPositiveSafeInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 1;
}

function derivedKeyId(domain: string, publicKeyHex: string): string {
  if (!HEX32_RE.test(publicKeyHex)) throw new Error('Ed25519 public key must be 64 lowercase hex characters');
  return createHash('sha256')
    .update(domain, 'ascii')
    .update(Buffer.from([0]))
    .update(Buffer.from(publicKeyHex, 'hex'))
    .digest('hex');
}

function verifyEd25519Hex(publicKeyHex: string, message: Buffer, signatureHex: string): boolean {
  if (!HEX32_RE.test(publicKeyHex) || !HEX64_RE.test(signatureHex)) return false;
  const spki = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(publicKeyHex, 'hex')]);
  const key = createPublicKey({ key: spki, format: 'der', type: 'spki' });
  return cryptoVerify(null, message, key, Buffer.from(signatureHex, 'hex'));
}

/** Parse and range-validate the 8 public signals of the `pilot-transfer-v3` Groth16 circuit. */
export function parsePilotPublicSignals(publicSignals: unknown): PilotPublicSignals | null {
  if (!isFieldElementArray(publicSignals, PILOT_PUBLIC_SIGNAL_COUNT)) return null;
  const evaluatedAtBig = BigInt(publicSignals[PILOT_SIGNAL_INDICES.evaluated_at]);
  const expiresAtBig = BigInt(publicSignals[PILOT_SIGNAL_INDICES.proof_expires_at]);
  const chainIdBig = BigInt(publicSignals[PILOT_SIGNAL_INDICES.domain_chain_id]);
  const registryBig = BigInt(publicSignals[PILOT_SIGNAL_INDICES.domain_registry]);
  if (
    evaluatedAtBig > MAX_SAFE_BIGINT ||
    expiresAtBig > MAX_SAFE_BIGINT ||
    chainIdBig > MAX_SAFE_BIGINT ||
    registryBig >= MAX_ADDRESS_BIGINT
  ) {
    return null;
  }
  return {
    projectionCommitment: publicSignals[PILOT_SIGNAL_INDICES.projection_commitment],
    authorizedIssuerRoot: publicSignals[PILOT_SIGNAL_INDICES.authorized_issuer_root],
    sanctionsRoot: publicSignals[PILOT_SIGNAL_INDICES.sanctions_root],
    authorizationNullifier: publicSignals[PILOT_SIGNAL_INDICES.authorization_nullifier],
    evaluatedAt: Number(evaluatedAtBig),
    proofExpiresAt: Number(expiresAtBig),
    domainChainId: Number(chainIdBig),
    domainRegistry: `0x${registryBig.toString(16).padStart(40, '0')}`,
  };
}

const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;

/** True when `vkey` has the snarkjs Groth16/BN254 shape of the 8-signal `pilot-transfer-v3` circuit. */
function isPilotVerificationKeyShape(vkey: Record<string, unknown>): boolean {
  return (
    vkey.protocol === 'groth16' &&
    vkey.curve === 'bn128' &&
    vkey.nPublic === PILOT_PUBLIC_SIGNAL_COUNT &&
    Array.isArray(vkey.IC) &&
    vkey.IC.length === PILOT_PUBLIC_SIGNAL_COUNT + 1
  );
}

/**
 * SHA-256 (lowercase hex) of the restricted canonical JSON encoding of a verification key object.
 * Use it to compute the `expectedVkeySha256` pin from a trusted key. It digests the parsed key,
 * so it differs from a SHA-256 of the key file's raw bytes. Throws if the value is not canonical-encodable.
 */
export function pilotVerificationKeySha256(verificationKey: unknown): string {
  return createHash('sha256').update(canonicalBytes(verificationKey)).digest('hex');
}

/**
 * Pure-TypeScript `pilot-transfer-v3` Groth16 verifier with domain, root, nullifier, and lifetime binding.
 * Fails closed: the clock, expected chain id and expected registry are mandatory, and the verification
 * key must be a Groth16/BN254 key with exactly 8 public inputs (optionally pinned by digest).
 */
export async function verifyPilotProof(
  proof: unknown,
  publicSignals: unknown,
  verificationKey: unknown,
  options: PilotVerifyOptions,
): Promise<PilotVerifyResult> {
  const reject = (signals: PilotPublicSignals | null, reasons: string[]): PilotVerifyResult => ({
    valid: false,
    proofValid: false,
    profile: PROFILE,
    signals,
    rejectionReasons: reasons,
  });
  if (!Array.isArray(publicSignals) || publicSignals.length !== PILOT_PUBLIC_SIGNAL_COUNT) {
    return reject(null, ['invalid_signal_count']);
  }
  if (!isFieldElementArray(publicSignals)) return reject(null, ['malformed_public_signals']);
  const signals = parsePilotPublicSignals(publicSignals);
  if (signals === null) return reject(null, ['invalid_signal_bounds']);
  if (!isPlainObject(proof) || !isPlainObject(verificationKey)) return reject(signals, ['invalid_proof_or_vkey']);
  if (!isPilotVerificationKeyShape(verificationKey)) return reject(signals, ['invalid_vkey_shape']);

  // JavaScript callers can omit the options object entirely; treat that as "nothing supplied".
  const opts: Partial<PilotVerifyOptions> = isPlainObject(options) ? options : {};
  if (opts.expectedVkeySha256 !== undefined) {
    let actual: string | null;
    try {
      actual = pilotVerificationKeySha256(verificationKey);
    } catch {
      actual = null;
    }
    if (typeof opts.expectedVkeySha256 !== 'string' || actual !== opts.expectedVkeySha256.toLowerCase()) {
      return reject(signals, ['vkey_mismatch']);
    }
  }

  const proofValid = await snarkjs.groth16.verify(verificationKey, publicSignals, proof);
  const rejectionReasons: string[] = [];
  if (!proofValid) rejectionReasons.push('groth16_invalid');
  if (signals.authorizationNullifier === '0') rejectionReasons.push('zero_nullifier');
  if (
    signals.evaluatedAt <= 0 ||
    signals.proofExpiresAt <= signals.evaluatedAt ||
    signals.proofExpiresAt - signals.evaluatedAt > PROOF_LIFETIME_SECONDS
  ) {
    rejectionReasons.push('invalid_proof_window');
  }
  if (opts.now === undefined) {
    rejectionReasons.push('missing_now');
  } else if (!isNonNegativeSafeInt(opts.now)) {
    // NaN or non-integer clocks make every comparison false, silently skipping expiry.
    rejectionReasons.push('invalid_now');
  } else {
    if (opts.now < signals.evaluatedAt) rejectionReasons.push('proof_not_yet_valid');
    if (opts.now >= signals.proofExpiresAt) rejectionReasons.push('proof_expired');
  }
  if (opts.expectedChainId === undefined) {
    rejectionReasons.push('missing_expected_chain_id');
  } else if (!isPositiveSafeInt(opts.expectedChainId)) {
    rejectionReasons.push('invalid_expected_chain_id');
  } else if (signals.domainChainId !== opts.expectedChainId) {
    rejectionReasons.push('chain_id_mismatch');
  }
  if (opts.expectedRegistry === undefined) {
    rejectionReasons.push('missing_expected_registry');
  } else if (typeof opts.expectedRegistry !== 'string' || !ADDRESS_RE.test(opts.expectedRegistry)) {
    rejectionReasons.push('invalid_expected_registry');
  } else if (signals.domainRegistry !== opts.expectedRegistry.toLowerCase()) {
    rejectionReasons.push('registry_mismatch');
  }
  if (opts.expectedSanctionsRoot !== undefined && signals.sanctionsRoot !== opts.expectedSanctionsRoot) {
    rejectionReasons.push('sanctions_root_mismatch');
  }
  if (
    opts.expectedAuthorizedIssuerRoot !== undefined &&
    signals.authorizedIssuerRoot !== opts.expectedAuthorizedIssuerRoot
  ) {
    rejectionReasons.push('issuer_root_mismatch');
  }
  if (
    opts.expectedProjectionCommitment !== undefined &&
    signals.projectionCommitment !== opts.expectedProjectionCommitment
  ) {
    rejectionReasons.push('projection_commitment_mismatch');
  }

  return {
    valid: rejectionReasons.length === 0,
    proofValid,
    profile: PROFILE,
    signals,
    rejectionReasons,
  };
}

/** Derive the canonical 64-hex WORM checkpoint key ID from a raw 32-byte Ed25519 public key (hex). */
export function wormCheckpointKeyId(publicKeyHex: string): string {
  return derivedKeyId('clearproof/worm-checkpoint-key/v1', publicKeyHex);
}

/** Derive the canonical 64-hex TRP-v3 bilateral peer key ID from a raw 32-byte Ed25519 public key (hex). */
export function bilateralKeyId(publicKeyHex: string): string {
  return derivedKeyId('clearproof/bilateral-peer-key/v1', publicKeyHex);
}

/** Derive the canonical 64-hex root-approval key ID from a raw 32-byte Ed25519 public key (hex). */
export function rootKeyId(publicKeyHex: string): string {
  return derivedKeyId('clearproof/root-key/v1', publicKeyHex);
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

/** Verify a signed HTTP TRP-v3 bilateral request offline against the sender VASP's Ed25519 public key. */
export function verifyBilateralRequestOffline(
  request: unknown,
  senderPublicKeyHex: string,
  options: BilateralRequestVerifyOptions = {},
): OfflineVerificationResult {
  if (!isPlainObject(request) || request.schema_version !== 'clearproof-trp-pilot-request-v3') {
    return { valid: false, reasons: ['invalid_schema'] };
  }
  if (
    request.profile !== 'clearproof-trp-pilot-v3' ||
    request.trp_version !== '3.1.0' ||
    typeof request.request_id !== 'string' ||
    typeof request.sender_did !== 'string' ||
    typeof request.recipient_did !== 'string' ||
    !isNonNegativeSafeInt(request.sent_at) ||
    typeof request.key_id !== 'string' ||
    !isPlainObject(request.payload) ||
    typeof request.signature !== 'string'
  ) {
    return { valid: false, reasons: ['malformed_request'] };
  }

  const reasons: string[] = [];
  if (recordDigest('clearproof/trp-pilot-payload/v3', request.payload) !== request.request_id) {
    reasons.push('payload_digest_mismatch');
  }
  if (!HEX32_RE.test(senderPublicKeyHex) || request.key_id !== bilateralKeyId(senderPublicKeyHex)) {
    reasons.push('key_id_mismatch');
  } else {
    const unsigned = {
      schema_version: request.schema_version,
      profile: request.profile,
      trp_version: request.trp_version,
      request_id: request.request_id,
      sender_did: request.sender_did,
      recipient_did: request.recipient_did,
      sent_at: request.sent_at,
      key_id: request.key_id,
      payload: request.payload,
    };
    const msg = Buffer.concat([Buffer.from('clearproof/trp-pilot-request/v3\0', 'ascii'), canonicalBytes(unsigned)]);
    if (!verifyEd25519Hex(senderPublicKeyHex, msg, request.signature)) reasons.push('invalid_signature');
  }

  if (options.expectedSenderDid !== undefined && request.sender_did !== options.expectedSenderDid) {
    reasons.push('sender_did_mismatch');
  }
  if (options.expectedRecipientDid !== undefined && request.recipient_did !== options.expectedRecipientDid) {
    reasons.push('recipient_did_mismatch');
  }
  if (options.now !== undefined && !isNonNegativeSafeInt(options.now)) {
    reasons.push('invalid_now');
  } else if (options.now !== undefined && request.sent_at > options.now) {
    reasons.push('sent_in_future');
  }
  return { valid: reasons.length === 0, reasons };
}

/** Verify a signed HTTP TRP-v3 bilateral response offline against the responder VASP's Ed25519 public key. */
export function verifyBilateralResponseOffline(
  response: unknown,
  responderPublicKeyHex: string,
  options: BilateralResponseVerifyOptions = {},
): OfflineVerificationResult {
  if (!isPlainObject(response) || response.schema_version !== 'clearproof-trp-pilot-response-v3') {
    return { valid: false, reasons: ['invalid_schema'] };
  }
  if (
    response.profile !== 'clearproof-trp-pilot-v3' ||
    response.trp_version !== '3.1.0' ||
    typeof response.request_id !== 'string' ||
    typeof response.receipt_id !== 'string' ||
    typeof response.responder_did !== 'string' ||
    typeof response.sender_did !== 'string' ||
    !isNonNegativeSafeInt(response.responded_at) ||
    typeof response.key_id !== 'string' ||
    typeof response.outcome !== 'string' ||
    typeof response.reason !== 'string' ||
    typeof response.signature !== 'string'
  ) {
    return { valid: false, reasons: ['malformed_response'] };
  }

  const reasons: string[] = [];
  if (!HEX32_RE.test(responderPublicKeyHex) || response.key_id !== bilateralKeyId(responderPublicKeyHex)) {
    reasons.push('key_id_mismatch');
  } else {
    const unsigned = {
      schema_version: response.schema_version,
      profile: response.profile,
      trp_version: response.trp_version,
      request_id: response.request_id,
      receipt_id: response.receipt_id,
      responder_did: response.responder_did,
      sender_did: response.sender_did,
      responded_at: response.responded_at,
      key_id: response.key_id,
      outcome: response.outcome,
      reason: response.reason,
    };
    const msg = Buffer.concat([Buffer.from('clearproof/trp-pilot-response/v3\0', 'ascii'), canonicalBytes(unsigned)]);
    if (!verifyEd25519Hex(responderPublicKeyHex, msg, response.signature)) reasons.push('invalid_signature');
  }

  if (options.expectedRequestId !== undefined && response.request_id !== options.expectedRequestId) {
    reasons.push('request_id_mismatch');
  }
  if (options.expectedReceiptId !== undefined && response.receipt_id !== options.expectedReceiptId) {
    reasons.push('receipt_id_mismatch');
  }
  if (options.expectedResponderDid !== undefined && response.responder_did !== options.expectedResponderDid) {
    reasons.push('responder_did_mismatch');
  }
  if (options.now !== undefined && !isNonNegativeSafeInt(options.now)) {
    reasons.push('invalid_now');
  } else if (options.now !== undefined && response.responded_at > options.now) {
    reasons.push('responded_in_future');
  }
  return { valid: reasons.length === 0, reasons };
}

const VALID_ROOT_KINDS: ReadonlySet<string> = new Set(['issuance-root', 'issuer-root', 'sanctions-root']);

interface ParsedAuthority {
  keyId: string;
  publicKey: string;
  notBefore: number;
  notAfter: number;
  compromisedAt: number | null;
  issuerDids: readonly string[];
}

interface ParsedQuorumPolicy {
  tenantId: string;
  chainId: number;
  registryAddress: string;
  kind: string;
  threshold: number;
  maxStalenessSeconds: number;
  authByKey: Map<string, ParsedAuthority>;
}

function parseQuorumPolicy(policy: unknown): ParsedQuorumPolicy | null {
  if (!isPlainObject(policy)) return null;
  const {
    tenant_id: tenantId,
    chain_id: chainId,
    registry_address: registryAddress,
    kind,
    threshold,
    max_staleness_seconds: maxStalenessSeconds,
    authorities,
  } = policy;
  if (
    typeof tenantId !== 'string' ||
    tenantId.length === 0 ||
    !isPositiveSafeInt(chainId) ||
    typeof registryAddress !== 'string' ||
    typeof kind !== 'string' ||
    !VALID_ROOT_KINDS.has(kind) ||
    !isPositiveSafeInt(threshold) ||
    threshold > 16 ||
    !isPositiveSafeInt(maxStalenessSeconds) ||
    maxStalenessSeconds > 86400 ||
    !Array.isArray(authorities) ||
    authorities.length === 0 ||
    authorities.length > 16 ||
    threshold > authorities.length ||
    threshold * 2 <= authorities.length
  ) {
    return null;
  }
  const authByKey = new Map<string, ParsedAuthority>();
  for (const raw of authorities) {
    if (!isPlainObject(raw)) return null;
    if (
      typeof raw.public_key !== 'string' ||
      !HEX32_RE.test(raw.public_key) ||
      raw.tenant_id !== tenantId ||
      raw.chain_id !== chainId ||
      raw.registry_address !== registryAddress ||
      !Array.isArray(raw.kinds) ||
      !raw.kinds.includes(kind) ||
      !isNonNegativeSafeInt(raw.not_before) ||
      !isPositiveSafeInt(raw.not_after) ||
      raw.not_after <= raw.not_before
    ) {
      return null;
    }
    const compromisedAt = raw.compromised_at ?? null;
    if (compromisedAt !== null && !isNonNegativeSafeInt(compromisedAt)) return null;
    const issuerDids = raw.issuer_dids ?? [];
    if (!Array.isArray(issuerDids) || !issuerDids.every((item): item is string => typeof item === 'string')) {
      return null;
    }
    const keyId = rootKeyId(raw.public_key);
    if (authByKey.has(keyId)) return null;
    authByKey.set(keyId, {
      keyId,
      publicKey: raw.public_key,
      notBefore: raw.not_before,
      notAfter: raw.not_after,
      compromisedAt,
      issuerDids,
    });
  }
  return { tenantId, chainId, registryAddress, kind, threshold, maxStalenessSeconds, authByKey };
}

/**
 * Verify an N-of-M multi-operator root quorum bundle (`clearproof-root-quorum-v1`) completely offline,
 * matching Python `src/protocol/root_quorum.py` byte-for-byte.
 */
export function verifyRootQuorumOffline(
  bundle: unknown,
  policy: unknown,
  now: number,
): OfflineRootQuorumResult {
  if (!isNonNegativeSafeInt(now)) {
    return { valid: false, validSigners: 0, threshold: 0, root: null, reasons: ['invalid_clock'] };
  }
  const parsedPolicy = parseQuorumPolicy(policy);
  if (parsedPolicy === null) {
    return { valid: false, validSigners: 0, threshold: 0, root: null, reasons: ['invalid_policy'] };
  }
  if (
    !isPlainObject(bundle) ||
    bundle.schema_version !== 'clearproof-root-quorum-v1' ||
    !isPlainObject(bundle.snapshot) ||
    !Array.isArray(bundle.attestations) ||
    bundle.attestations.length === 0
  ) {
    return { valid: false, validSigners: 0, threshold: parsedPolicy.threshold, root: null, reasons: ['malformed_bundle'] };
  }
  const snap = bundle.snapshot;
  if (
    snap.schema_version !== 'clearproof-root-snapshot-v1' ||
    typeof snap.root !== 'string' ||
    snap.root.length === 0 ||
    !isNonNegativeSafeInt(snap.issued_at) ||
    !isPositiveSafeInt(snap.expires_at)
  ) {
    return { valid: false, validSigners: 0, threshold: parsedPolicy.threshold, root: null, reasons: ['malformed_snapshot'] };
  }
  if (
    snap.tenant_id !== parsedPolicy.tenantId ||
    snap.chain_id !== parsedPolicy.chainId ||
    snap.registry_address !== parsedPolicy.registryAddress ||
    snap.kind !== parsedPolicy.kind
  ) {
    return { valid: false, validSigners: 0, threshold: parsedPolicy.threshold, root: null, reasons: ['scope_mismatch'] };
  }
  if (!(snap.issued_at <= now && now < snap.expires_at) || now - snap.issued_at > parsedPolicy.maxStalenessSeconds) {
    return { valid: false, validSigners: 0, threshold: parsedPolicy.threshold, root: null, reasons: ['stale_or_expired_snapshot'] };
  }

  let signingMessage: Buffer;
  try {
    signingMessage = Buffer.concat([Buffer.from('clearproof/root-approval/v1\0', 'ascii'), canonicalBytes(snap)]);
  } catch {
    return { valid: false, validSigners: 0, threshold: parsedPolicy.threshold, root: null, reasons: ['noncanonical_snapshot'] };
  }

  const seenKeys = new Set<string>();
  let validSigners = 0;
  for (const att of bundle.attestations) {
    if (
      !isPlainObject(att) ||
      typeof att.key_id !== 'string' ||
      typeof att.signature !== 'string' ||
      !isNonNegativeSafeInt(att.signed_at)
    ) {
      return { valid: false, validSigners, threshold: parsedPolicy.threshold, root: null, reasons: ['malformed_attestation'] };
    }
    if (seenKeys.has(att.key_id)) {
      return { valid: false, validSigners, threshold: parsedPolicy.threshold, root: null, reasons: ['duplicate_operator_attestation'] };
    }
    seenKeys.add(att.key_id);
    const auth = parsedPolicy.authByKey.get(att.key_id);
    if (!auth) continue;
    // `signed_at` is outside the Ed25519 signature (anyone can rewrite it), so it is informational
    // only. Authority validity is judged against the signed snapshot's `issued_at` and the verifier clock.
    if (
      !(auth.notBefore <= snap.issued_at && now < auth.notAfter) ||
      (auth.compromisedAt !== null && auth.compromisedAt <= now) ||
      (snap.kind === 'issuance-root' && (typeof snap.issuer_did !== 'string' || !auth.issuerDids.includes(snap.issuer_did)))
    ) {
      continue;
    }
    if (verifyEd25519Hex(auth.publicKey, signingMessage, att.signature)) {
      validSigners += 1;
    }
  }

  if (validSigners < parsedPolicy.threshold) {
    return { valid: false, validSigners, threshold: parsedPolicy.threshold, root: null, reasons: ['insufficient_quorum'] };
  }
  return { valid: true, validSigners, threshold: parsedPolicy.threshold, root: snap.root, reasons: [] };
}

/**
 * Reconcile candidate root quorum bundles completely offline, halting on multi-operator disagreement.
 */
export function reconcileRootQuorumOffline(
  bundles: unknown,
  policy: unknown,
  now: number,
): OfflineRootQuorumReconcileResult {
  if (!Array.isArray(bundles) || bundles.length === 0) {
    return { valid: false, root: null, conflictingRoots: [], reasons: ['empty_bundles'] };
  }
  const roots = new Set<string>();
  for (const bundle of bundles) {
    const res = verifyRootQuorumOffline(bundle, policy, now);
    if (!res.valid || res.root === null) {
      return { valid: false, root: null, conflictingRoots: [], reasons: res.reasons };
    }
    roots.add(res.root);
  }
  if (roots.size > 1) {
    return {
      valid: false,
      root: null,
      conflictingRoots: [...roots].sort(),
      reasons: ['quorum_disagreement'],
    };
  }
  return { valid: true, root: [...roots][0], conflictingRoots: [], reasons: [] };
}
