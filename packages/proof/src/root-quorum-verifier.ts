/** Pure-TypeScript offline verifier and digest-based reconciler for N-of-M root quorum bundles. */
import { canonicalBytes, recordDigest } from './canonical.js';
import { parseTarget } from './discovery-profile.js';
import { isFieldElementString } from './field.js';
import {
  HEX32_RE,
  HEX64_RE,
  derivedKeyId,
  isNonNegativeSafeInt,
  isPlainObject,
  isPositiveSafeInt,
  verifyEd25519Hex,
} from './verifier-primitives.js';

const VALID_ROOT_KINDS: ReadonlySet<string> = new Set(['issuance-root', 'issuer-root', 'sanctions-root']);
const OPAQUE_ID_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const ADDRESS_RE = /^0x[0-9a-f]{40}$/;
const ZERO_ADDRESS = `0x${'0'.repeat(40)}`;
const MAX_SNAPSHOT_LIFETIME_SECONDS = 86400;
const ROOT_SNAPSHOT_KEYS: ReadonlySet<string> = new Set([
  'schema_version',
  'proof_profile',
  'tenant_id',
  'chain_id',
  'registry_address',
  'kind',
  'issuer_did',
  'root',
  'tree_depth',
  'source_digest',
  'revision',
  'previous_digest',
  'issued_at',
  'expires_at',
  'key_id',
]);

const ATTESTATION_KEYS: ReadonlySet<string> = new Set(['key_id', 'signature', 'signed_at']);
const QUORUM_BUNDLE_KEYS: ReadonlySet<string> = new Set(['schema_version', 'snapshot', 'attestations']);
const QUORUM_POLICY_KEYS: ReadonlySet<string> = new Set([
  'tenant_id',
  'chain_id',
  'registry_address',
  'kind',
  'threshold',
  'max_staleness_seconds',
  'authorities',
]);
const ROOT_AUTHORITY_KEYS: ReadonlySet<string> = new Set([
  'public_key',
  'tenant_id',
  'chain_id',
  'registry_address',
  'kinds',
  'issuer_dids',
  'not_before',
  'not_after',
  'compromised_at',
]);

function normalizeRootSnapshot(raw: Record<string, unknown>): Record<string, unknown> {
  return {
    schema_version: 'clearproof-root-snapshot-v1',
    proof_profile: 'clearproof-credential-v1',
    issuer_did: null,
    previous_digest: null,
    ...raw,
  };
}

function isCanonicalDidWeb(value: unknown): value is string {
  if (typeof value !== 'string' || !value.startsWith('did:web:')) return false;
  try {
    return parseTarget(value).did === value;
  } catch {
    return false;
  }
}

function isValidRootSnapshot(snap: Record<string, unknown>): boolean {
  if (
    snap.schema_version !== 'clearproof-root-snapshot-v1' ||
    snap.proof_profile !== 'clearproof-credential-v1' ||
    typeof snap.tenant_id !== 'string' ||
    !OPAQUE_ID_RE.test(snap.tenant_id) ||
    !isPositiveSafeInt(snap.chain_id) ||
    typeof snap.registry_address !== 'string' ||
    !ADDRESS_RE.test(snap.registry_address) ||
    snap.registry_address === ZERO_ADDRESS ||
    typeof snap.kind !== 'string' ||
    !VALID_ROOT_KINDS.has(snap.kind) ||
    !isFieldElementString(snap.root) ||
    !isPositiveSafeInt(snap.tree_depth) ||
    snap.tree_depth > 32 ||
    typeof snap.source_digest !== 'string' ||
    !HEX32_RE.test(snap.source_digest) ||
    !isPositiveSafeInt(snap.revision) ||
    !isNonNegativeSafeInt(snap.issued_at) ||
    !isPositiveSafeInt(snap.expires_at) ||
    !(snap.issued_at < snap.expires_at && snap.expires_at - snap.issued_at <= MAX_SNAPSHOT_LIFETIME_SECONDS) ||
    typeof snap.key_id !== 'string' ||
    !HEX32_RE.test(snap.key_id)
  ) {
    return false;
  }
  const expectedPrev =
    snap.revision === 1
      ? snap.previous_digest === null
      : typeof snap.previous_digest === 'string' && HEX32_RE.test(snap.previous_digest);
  if (!expectedPrev) return false;
  if (snap.kind === 'issuance-root') {
    return isCanonicalDidWeb(snap.issuer_did);
  }
  return snap.issuer_did === null;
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

/** Derive the canonical 64-hex root-approval key ID from a raw 32-byte Ed25519 public key (hex). */
export function rootKeyId(publicKeyHex: string): string {
  return derivedKeyId('clearproof/root-key/v1', publicKeyHex);
}

function parseQuorumPolicy(policy: unknown): ParsedQuorumPolicy | null {
  if (!isPlainObject(policy) || !Object.keys(policy).every(key => QUORUM_POLICY_KEYS.has(key))) return null;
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
    !OPAQUE_ID_RE.test(tenantId) ||
    !isPositiveSafeInt(chainId) ||
    typeof registryAddress !== 'string' ||
    !ADDRESS_RE.test(registryAddress) ||
    registryAddress === ZERO_ADDRESS ||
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
    if (!isPlainObject(raw) || !Object.keys(raw).every(key => ROOT_AUTHORITY_KEYS.has(key))) return null;
    if (
      typeof raw.public_key !== 'string' ||
      !HEX32_RE.test(raw.public_key) ||
      raw.tenant_id !== tenantId ||
      raw.chain_id !== chainId ||
      raw.registry_address !== registryAddress ||
      !Array.isArray(raw.kinds) ||
      raw.kinds.length === 0 ||
      raw.kinds.length > 3 ||
      !raw.kinds.every((item): item is string => typeof item === 'string' && VALID_ROOT_KINDS.has(item)) ||
      new Set(raw.kinds).size !== raw.kinds.length ||
      !raw.kinds.includes(kind) ||
      !isNonNegativeSafeInt(raw.not_before) ||
      !isPositiveSafeInt(raw.not_after) ||
      raw.not_after <= raw.not_before
    ) {
      return null;
    }
    const compromisedAt = Object.prototype.hasOwnProperty.call(raw, 'compromised_at') ? raw.compromised_at : null;
    if (compromisedAt !== null && !isNonNegativeSafeInt(compromisedAt)) return null;
    const issuerDids = Object.prototype.hasOwnProperty.call(raw, 'issuer_dids') ? raw.issuer_dids : [];
    if (
      !Array.isArray(issuerDids) ||
      issuerDids.length > 256 ||
      !issuerDids.every(isCanonicalDidWeb) ||
      new Set(issuerDids).size !== issuerDids.length
    ) {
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
  verifiedAt?: number,
): OfflineRootQuorumResult {
  if (!isNonNegativeSafeInt(now)) {
    return { valid: false, validSigners: 0, threshold: 0, root: null, reasons: ['invalid_clock'] };
  }
  const reviewAt = verifiedAt === undefined ? now : verifiedAt;
  if (!isNonNegativeSafeInt(reviewAt) || reviewAt < now) {
    return { valid: false, validSigners: 0, threshold: 0, root: null, reasons: ['invalid_clock'] };
  }
  const parsedPolicy = parseQuorumPolicy(policy);
  if (parsedPolicy === null) {
    return { valid: false, validSigners: 0, threshold: 0, root: null, reasons: ['invalid_policy'] };
  }
  if (
    !isPlainObject(bundle) ||
    !Object.keys(bundle).every(key => QUORUM_BUNDLE_KEYS.has(key)) ||
    (Object.prototype.hasOwnProperty.call(bundle, 'schema_version')
      ? bundle.schema_version !== 'clearproof-root-quorum-v1'
      : false) ||
    !isPlainObject(bundle.snapshot) ||
    !Array.isArray(bundle.attestations) ||
    bundle.attestations.length === 0 ||
    bundle.attestations.length > 64
  ) {
    return { valid: false, validSigners: 0, threshold: parsedPolicy.threshold, root: null, reasons: ['malformed_bundle'] };
  }
  const snap = normalizeRootSnapshot(bundle.snapshot);
  if (!isValidRootSnapshot(snap)) {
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
  const issuedAt = snap.issued_at as number;
  const expiresAt = snap.expires_at as number;
  if (!(issuedAt <= now && now < expiresAt) || now - issuedAt > parsedPolicy.maxStalenessSeconds) {
    return { valid: false, validSigners: 0, threshold: parsedPolicy.threshold, root: null, reasons: ['stale_or_expired_snapshot'] };
  }

  let signingMessage: Buffer;
  try {
    signingMessage = Buffer.concat([Buffer.from('clearproof/root-approval/v1\0', 'ascii'), canonicalBytes(snap)]);
  } catch {
    return { valid: false, validSigners: 0, threshold: parsedPolicy.threshold, root: null, reasons: ['noncanonical_snapshot'] };
  }
  if (!Object.keys(snap).every(key => ROOT_SNAPSHOT_KEYS.has(key))) {
    return { valid: false, validSigners: 0, threshold: parsedPolicy.threshold, root: null, reasons: ['malformed_snapshot'] };
  }

  const seenKeys = new Set<string>();
  let validSigners = 0;
  for (const att of bundle.attestations) {
    if (
      !isPlainObject(att) ||
      !Object.keys(att).every(key => ATTESTATION_KEYS.has(key)) ||
      typeof att.key_id !== 'string' ||
      !HEX32_RE.test(att.key_id) ||
      typeof att.signature !== 'string' ||
      !HEX64_RE.test(att.signature) ||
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
      !(auth.notBefore <= issuedAt && now < auth.notAfter) ||
      (auth.compromisedAt !== null && auth.compromisedAt <= reviewAt) ||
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
  return { valid: true, validSigners, threshold: parsedPolicy.threshold, root: snap.root as string, reasons: [] };
}

/**
 * Reconcile candidate root quorum bundles completely offline, halting on multi-operator disagreement.
 * Compares full canonical snapshot digests (`clearproof/root-snapshot/v1`), matching Python
 * `reconcile_quorum_candidates`, so conflicting metadata (such as different `expires_at` or `revision`
 * for the same `root`) also triggers `quorum_disagreement`.
 */
export function reconcileRootQuorumOffline(
  bundles: unknown,
  policy: unknown,
  now: number,
  verifiedAt?: number,
): OfflineRootQuorumReconcileResult {
  if (!Array.isArray(bundles) || bundles.length === 0) {
    return { valid: false, root: null, conflictingRoots: [], reasons: ['empty_bundles'] };
  }
  const slots = new Set<string>();
  const digests = new Set<string>();
  const roots = new Set<string>();
  for (const bundle of bundles) {
    const res = verifyRootQuorumOffline(bundle, policy, now, verifiedAt);
    if (!res.valid || res.root === null) {
      return { valid: false, root: null, conflictingRoots: [], reasons: res.reasons };
    }
    const snap = normalizeRootSnapshot((bundle as { snapshot: Record<string, unknown> }).snapshot);
    slots.add(
      `${snap.kind}|${snap.chain_id}|${snap.registry_address}|${typeof snap.issuer_did === 'string' ? snap.issuer_did : ''}|${snap.revision}`,
    );
    digests.add(recordDigest('clearproof/root-snapshot/v1', snap));
    roots.add(res.root);
  }
  if (slots.size > 1) {
    return {
      valid: false,
      root: null,
      conflictingRoots: [],
      reasons: ['mixed_scope_or_revision'],
    };
  }
  if (digests.size > 1) {
    return {
      valid: false,
      root: null,
      conflictingRoots: [...roots].sort(),
      reasons: ['quorum_disagreement'],
    };
  }
  return { valid: true, root: [...roots][0], conflictingRoots: [], reasons: [] };
}
