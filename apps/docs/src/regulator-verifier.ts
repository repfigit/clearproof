/** Browser-safe WebCrypto offline verifiers for `pilot-transfer-v3` 8-signal statements and FATF supervisor packs. */

export const BN254_SCALAR_MODULUS = BigInt(
  '21888242871839275222246405745257275088548364400416034343698204186575808495617',
);

/** Canonical decimal BN254 scalar: no sign, no leading zeros, below the modulus. */
export function isFieldElementString(value: unknown): value is string {
  return typeof value === 'string' && /^(0|[1-9][0-9]{0,77})$/.test(value) && BigInt(value) < BN254_SCALAR_MODULUS;
}

export const PILOT_V3_SIGNAL_COUNT = 8;
export const PILOT_PROOF_LIFETIME_SECONDS = 300;
export const GENESIS_WORM_HASH = '0'.repeat(64);

const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);
const MAX_ADDRESS_BIGINT = BigInt(1) << BigInt(160);
const HEX32_RE = /^[0-9a-f]{64}$/;
const HEX64_RE = /^[0-9a-f]{128}$/;
const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

export const PILOT_V3_SIGNAL_LABELS: readonly string[] = [
  'projection_commitment',
  'authorized_issuer_root',
  'sanctions_root',
  'authorization_nullifier',
  'evaluated_at',
  'proof_expires_at',
  'domain_chain_id',
  'domain_registry',
];

export const PILOT_V3_BASELINE_SIGNALS: readonly string[] = [
  '19847291847291847291847291847291847291847291847291847291847291',
  '8472918472918472918472918472918472918472918472918472918472918',
  '5184729184729184729184729184729184729184729184729184729184729',
  '7784729184729184729184729184729184729184729184729184729184729',
  '1770000000',
  '1770000300',
  '11155111',
  '976161433128046028344903497499941628098180831233',
];

export interface PilotV3Preset {
  id: string;
  label: string;
  summary: string;
  mutate: (baseline: readonly string[]) => string[];
}

export const PILOT_V3_PRESETS: readonly PilotV3Preset[] = [
  {
    id: 'valid-sepolia',
    label: 'Valid pilot-transfer-v3 statement',
    summary: 'All 8 signals within BN254/uint53/address bounds, 300s lifetime window, Sepolia domain binding.',
    mutate: baseline => [...baseline],
  },
  {
    id: 'window-too-long',
    label: 'Lifetime > 300s',
    summary: 'Sets proof_expires_at to evaluated_at + 600s — exceeds the 300-second circuit ceiling.',
    mutate: baseline => {
      const next = [...baseline];
      next[5] = String(Number(next[4]) + 600);
      return next;
    },
  },
  {
    id: 'zero-nullifier',
    label: 'Zero authorization nullifier',
    summary: 'Sets authorization_nullifier to 0 — rejected fail-closed before authorization consumption.',
    mutate: baseline => {
      const next = [...baseline];
      next[3] = '0';
      return next;
    },
  },
  {
    id: 'overflow-registry',
    label: 'Overflow registry (>= 2^160)',
    summary: 'Sets domain_registry beyond 160-bit EVM address width — rejected at signal boundary.',
    mutate: baseline => {
      const next = [...baseline];
      next[7] = MAX_ADDRESS_BIGINT.toString();
      return next;
    },
  },
];

export interface PilotV3InspectionResult {
  profile: 'pilot-transfer-v3';
  valid: boolean;
  decoded: {
    evaluated_at: number;
    proof_expires_at: number;
    lifetime_seconds: number;
    domain_chain_id: number;
    domain_registry: string;
  } | null;
  rejection_reasons: string[];
}

export function inspectPilotV3SignalsInBrowser(
  signals: readonly string[],
  expectedChainId?: number,
): PilotV3InspectionResult {
  if (signals.length !== PILOT_V3_SIGNAL_COUNT) {
    return { profile: 'pilot-transfer-v3', valid: false, decoded: null, rejection_reasons: ['invalid_signal_count'] };
  }
  if (!signals.every(isFieldElementString)) {
    return { profile: 'pilot-transfer-v3', valid: false, decoded: null, rejection_reasons: ['malformed_public_signals'] };
  }
  const evaluatedAtBig = BigInt(signals[4]);
  const expiresAtBig = BigInt(signals[5]);
  const chainIdBig = BigInt(signals[6]);
  const registryBig = BigInt(signals[7]);
  if (
    evaluatedAtBig > MAX_SAFE_BIGINT ||
    expiresAtBig > MAX_SAFE_BIGINT ||
    chainIdBig > MAX_SAFE_BIGINT ||
    registryBig >= MAX_ADDRESS_BIGINT
  ) {
    return { profile: 'pilot-transfer-v3', valid: false, decoded: null, rejection_reasons: ['invalid_signal_bounds'] };
  }
  const evaluatedAt = Number(evaluatedAtBig);
  const proofExpiresAt = Number(expiresAtBig);
  const domainChainId = Number(chainIdBig);
  const domainRegistry = `0x${registryBig.toString(16).padStart(40, '0')}`;
  const reasons: string[] = [];
  if (signals[3] === '0') reasons.push('zero_nullifier');
  if (evaluatedAt <= 0 || proofExpiresAt <= evaluatedAt || proofExpiresAt - evaluatedAt > PILOT_PROOF_LIFETIME_SECONDS) {
    reasons.push('invalid_proof_window');
  }
  if (expectedChainId !== undefined && domainChainId !== expectedChainId) {
    reasons.push('chain_id_mismatch');
  }
  return {
    profile: 'pilot-transfer-v3',
    valid: reasons.length === 0,
    decoded: {
      evaluated_at: evaluatedAt,
      proof_expires_at: proofExpiresAt,
      lifetime_seconds: proofExpiresAt - evaluatedAt,
      domain_chain_id: domainChainId,
      domain_registry: domainRegistry,
    },
    rejection_reasons: reasons,
  };
}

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

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && Object.getPrototypeOf(value) === Object.prototype;
}

export function canonicalJsonString(value: unknown): string {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new Error('Non-integer number');
    return String(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalJsonString).join(',')}]`;
  }
  if (isPlainObject(value)) {
    const keys = Object.keys(value).sort();
    return `{${keys.map(key => `${JSON.stringify(key)}:${canonicalJsonString(value[key])}`).join(',')}}`;
  }
  throw new Error('Unsupported value');
}

export function containsForbiddenKeys(value: unknown): boolean {
  if (Array.isArray(value)) return value.some(containsForbiddenKeys);
  if (isPlainObject(value)) {
    return Object.entries(value).some(([k, v]) => FORBIDDEN_SUPERVISOR_KEYS.has(k) || containsForbiddenKeys(v));
  }
  return false;
}

function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(new ArrayBuffer(hex.length / 2));
  for (let i = 0; i < bytes.length; i += 1) {
    bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

async function sha256Hex(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return bytesToHex(new Uint8Array(digest));
}

function concatBytes(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

const encoder = new TextEncoder();

async function verifyEd25519WebCrypto(
  publicKeyHex: string,
  message: Uint8Array<ArrayBuffer>,
  signatureHex: string,
): Promise<boolean> {
  if (!HEX32_RE.test(publicKeyHex) || !HEX64_RE.test(signatureHex)) return false;
  const spki = concatBytes(ED25519_SPKI_PREFIX, hexToBytes(publicKeyHex));
  const key = await globalThis.crypto.subtle.importKey('spki', spki, { name: 'Ed25519' }, false, ['verify']);
  return globalThis.crypto.subtle.verify('Ed25519', key, hexToBytes(signatureHex), message);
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

const VALID_ROOT_KINDS: ReadonlySet<string> = new Set([
  'sanctions-root',
  // Must match the Python RootKind literal and the SDK verifier exactly.
  'issuer-root',
  'issuance-root',
]);

function isSafeNonNegativeInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;
}

function isSafePositiveInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

interface ParsedBrowserAuthority {
  publicKey: string;
  notBefore: number;
  notAfter: number;
  compromisedAt: number | null;
  issuerDids: string[];
}

interface ParsedBrowserQuorumPolicy {
  tenantId: string;
  chainId: number;
  registryAddress: string;
  kind: string;
  threshold: number;
  maxStalenessSeconds: number;
  authByKey: Map<string, ParsedBrowserAuthority>;
}

async function parseBrowserQuorumPolicy(policy: unknown): Promise<ParsedBrowserQuorumPolicy | null> {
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
    !isSafePositiveInt(chainId) ||
    typeof registryAddress !== 'string' ||
    typeof kind !== 'string' ||
    !VALID_ROOT_KINDS.has(kind) ||
    !isSafePositiveInt(threshold) ||
    threshold > 16 ||
    !isSafePositiveInt(maxStalenessSeconds) ||
    maxStalenessSeconds > 86400 ||
    !Array.isArray(authorities) ||
    authorities.length === 0 ||
    authorities.length > 16 ||
    threshold > authorities.length ||
    threshold * 2 <= authorities.length
  ) {
    return null;
  }
  const authByKey = new Map<string, ParsedBrowserAuthority>();
  for (const raw of authorities) {
    if (
      !isPlainObject(raw) ||
      typeof raw.public_key !== 'string' ||
      !HEX32_RE.test(raw.public_key) ||
      raw.tenant_id !== tenantId ||
      raw.chain_id !== chainId ||
      raw.registry_address !== registryAddress ||
      !Array.isArray(raw.kinds) ||
      !raw.kinds.includes(kind) ||
      !isSafeNonNegativeInt(raw.not_before) ||
      !isSafePositiveInt(raw.not_after) ||
      raw.not_after <= raw.not_before
    ) {
      return null;
    }
    const compromisedAt = raw.compromised_at ?? null;
    if (compromisedAt !== null && !isSafeNonNegativeInt(compromisedAt)) return null;
    const issuerDids = raw.issuer_dids ?? [];
    if (!Array.isArray(issuerDids) || !issuerDids.every((item): item is string => typeof item === 'string')) {
      return null;
    }
    const keyId = await sha256Hex(concatBytes(encoder.encode('clearproof/root-key/v1\0'), hexToBytes(raw.public_key)));
    if (authByKey.has(keyId)) return null;
    authByKey.set(keyId, {
      publicKey: raw.public_key,
      notBefore: raw.not_before,
      notAfter: raw.not_after,
      compromisedAt,
      issuerDids,
    });
  }
  return { tenantId, chainId, registryAddress, kind, threshold, maxStalenessSeconds, authByKey };
}

export interface BrowserRootQuorumResult {
  valid: boolean;
  valid_signers: number;
  threshold: number;
  root: string | null;
  conflicting_roots: string[];
  reasons: string[];
  elapsed_ms: number;
}

async function verifyParsedQuorumBundle(
  bundle: unknown,
  parsedPolicy: ParsedBrowserQuorumPolicy,
  now: number,
): Promise<{ valid: boolean; validSigners: number; root: string | null; reasons: string[] }> {
  if (
    !isPlainObject(bundle) ||
    bundle.schema_version !== 'clearproof-root-quorum-v1' ||
    !isPlainObject(bundle.snapshot) ||
    !Array.isArray(bundle.attestations) ||
    bundle.attestations.length === 0
  ) {
    return { valid: false, validSigners: 0, root: null, reasons: ['malformed_bundle'] };
  }
  const snap = bundle.snapshot;
  if (
    snap.schema_version !== 'clearproof-root-snapshot-v1' ||
    typeof snap.root !== 'string' ||
    snap.root.length === 0 ||
    !isSafeNonNegativeInt(snap.issued_at) ||
    !isSafePositiveInt(snap.expires_at)
  ) {
    return { valid: false, validSigners: 0, root: null, reasons: ['malformed_snapshot'] };
  }
  if (
    snap.tenant_id !== parsedPolicy.tenantId ||
    snap.chain_id !== parsedPolicy.chainId ||
    snap.registry_address !== parsedPolicy.registryAddress ||
    snap.kind !== parsedPolicy.kind
  ) {
    return { valid: false, validSigners: 0, root: null, reasons: ['scope_mismatch'] };
  }
  if (!(snap.issued_at <= now && now < snap.expires_at) || now - snap.issued_at > parsedPolicy.maxStalenessSeconds) {
    return { valid: false, validSigners: 0, root: null, reasons: ['stale_or_expired_snapshot'] };
  }
  const signingMessage = concatBytes(
    encoder.encode('clearproof/root-approval/v1\0'),
    encoder.encode(canonicalJsonString(snap)),
  );
  const seenKeys = new Set<string>();
  let validSigners = 0;
  for (const att of bundle.attestations) {
    if (
      !isPlainObject(att) ||
      typeof att.key_id !== 'string' ||
      typeof att.signature !== 'string' ||
      !isSafeNonNegativeInt(att.signed_at)
    ) {
      return { valid: false, validSigners, root: null, reasons: ['malformed_attestation'] };
    }
    if (seenKeys.has(att.key_id)) {
      return { valid: false, validSigners, root: null, reasons: ['duplicate_operator_attestation'] };
    }
    seenKeys.add(att.key_id);
    const auth = parsedPolicy.authByKey.get(att.key_id);
    // `signed_at` is outside the Ed25519 signature (anyone can rewrite it), so it is informational
    // only. Authority validity is judged against the signed snapshot's `issued_at` and the verifier clock.
    if (
      !auth ||
      !(auth.notBefore <= snap.issued_at && now < auth.notAfter) ||
      (auth.compromisedAt !== null && auth.compromisedAt <= now) ||
      (snap.kind === 'issuance-root' &&
        (typeof snap.issuer_did !== 'string' || !auth.issuerDids.includes(snap.issuer_did)))
    ) {
      continue;
    }
    if (await verifyEd25519WebCrypto(auth.publicKey, signingMessage, att.signature)) {
      validSigners += 1;
    }
  }
  if (validSigners < parsedPolicy.threshold) {
    return { valid: false, validSigners, root: null, reasons: ['insufficient_quorum'] };
  }
  return { valid: true, validSigners, root: snap.root, reasons: [] };
}

/**
 * Pure WebCrypto offline verifier for a single N-of-M root quorum bundle (`clearproof-root-quorum-v1`).
 * Matches Python `src/protocol/root_quorum.py` and `@clearproof/proof` `verifyRootQuorumOffline` byte-for-byte.
 */
export async function verifyRootQuorumInBrowser(
  bundleJson: string,
  policyJson: string,
  now: number,
): Promise<BrowserRootQuorumResult> {
  const started = performance.now();
  const done = (
    valid: boolean,
    validSigners: number,
    threshold: number,
    root: string | null,
    reasons: string[],
  ): BrowserRootQuorumResult => ({
    valid,
    valid_signers: validSigners,
    threshold,
    root,
    conflicting_roots: [],
    reasons,
    elapsed_ms: Math.max(0, Math.round(performance.now() - started)),
  });
  if (!isSafeNonNegativeInt(now)) return done(false, 0, 0, null, ['invalid_clock']);
  let bundle: unknown;
  let policy: unknown;
  try {
    bundle = JSON.parse(bundleJson);
    policy = JSON.parse(policyJson);
  } catch {
    return done(false, 0, 0, null, ['invalid_json']);
  }
  const parsedPolicy = await parseBrowserQuorumPolicy(policy);
  if (parsedPolicy === null) return done(false, 0, 0, null, ['invalid_policy']);
  const res = await verifyParsedQuorumBundle(bundle, parsedPolicy, now);
  return done(res.valid, res.validSigners, parsedPolicy.threshold, res.root, res.reasons);
}

/**
 * Pure WebCrypto offline reconciler for candidate N-of-M root quorum bundles.
 * Halts fail-closed (`quorum_disagreement`) whenever distinct valid operator quorums sign conflicting roots.
 */
export async function reconcileRootQuorumInBrowser(
  bundlesJson: string,
  policyJson: string,
  now: number,
): Promise<BrowserRootQuorumResult> {
  const started = performance.now();
  const done = (
    valid: boolean,
    validSigners: number,
    threshold: number,
    root: string | null,
    conflictingRoots: string[],
    reasons: string[],
  ): BrowserRootQuorumResult => ({
    valid,
    valid_signers: validSigners,
    threshold,
    root,
    conflicting_roots: conflictingRoots,
    reasons,
    elapsed_ms: Math.max(0, Math.round(performance.now() - started)),
  });
  if (!isSafeNonNegativeInt(now)) return done(false, 0, 0, null, [], ['invalid_clock']);
  let bundles: unknown;
  let policy: unknown;
  try {
    bundles = JSON.parse(bundlesJson);
    policy = JSON.parse(policyJson);
  } catch {
    return done(false, 0, 0, null, [], ['invalid_json']);
  }
  const parsedPolicy = await parseBrowserQuorumPolicy(policy);
  if (parsedPolicy === null) return done(false, 0, 0, null, [], ['invalid_policy']);
  if (!Array.isArray(bundles) || bundles.length === 0) {
    return done(false, 0, parsedPolicy.threshold, null, [], ['empty_bundles']);
  }
  const roots = new Set<string>();
  let minSigners = Number.MAX_SAFE_INTEGER;
  for (const bundle of bundles) {
    const res = await verifyParsedQuorumBundle(bundle, parsedPolicy, now);
    if (!res.valid || res.root === null) {
      return done(false, res.validSigners, parsedPolicy.threshold, null, [], res.reasons);
    }
    roots.add(res.root);
    minSigners = Math.min(minSigners, res.validSigners);
  }
  if (roots.size > 1) {
    return done(false, minSigners, parsedPolicy.threshold, null, [...roots].sort(), ['quorum_disagreement']);
  }
  return done(true, minSigners, parsedPolicy.threshold, [...roots][0], [], []);
}

