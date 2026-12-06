/** Pure WebCrypto offline verifier and digest-based reconciler for N-of-M root quorum bundles. */
import { isFieldElementString } from './pilot-signals';
import {
  HEX32_RE,
  HEX64_RE,
  canonicalJsonString,
  concatBytes,
  encoder,
  hexToBytes,
  isPlainObject,
  isSafeNonNegativeInt,
  isSafePositiveInt,
  sha256Hex,
  verifyEd25519WebCrypto,
} from './primitives';

const VALID_ROOT_KINDS: ReadonlySet<string> = new Set([
  'sanctions-root',
  // Must match the Python RootKind literal and the SDK verifier exactly.
  'issuer-root',
  'issuance-root',
]);
const OPAQUE_ID_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const ADDRESS_RE = /^0x[0-9a-f]{40}$/;
const ZERO_ADDRESS = `0x${'0'.repeat(40)}`;
const MAX_SNAPSHOT_LIFETIME_SECONDS = 86400;
const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const PATH_PART_RE = /^[A-Za-z0-9._-]+$/;
const AUTHORITY_RE = /^([a-z0-9.-]+)(?::([1-9][0-9]{0,4}))?$/;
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

function normalizeBrowserRootSnapshot(raw: Record<string, unknown>): Record<string, unknown> {
  return {
    schema_version: 'clearproof-root-snapshot-v1',
    proof_profile: 'clearproof-credential-v1',
    issuer_did: null,
    previous_digest: null,
    ...raw,
  };
}

function isCanonicalDidWeb(value: unknown): value is string {
  if (typeof value !== 'string' || value.length > 512 || !value.startsWith('did:web:')) return false;
  const parts = value.slice(8).split(':');
  const authority = parts[0].replaceAll('%3A', ':');
  const match = AUTHORITY_RE.exec(authority);
  if (!match) return false;
  const [, host, portString] = match;
  const labels = host.split('.');
  if (
    host.length > 253 ||
    labels.length < 2 ||
    !/[a-z]/.test(labels[labels.length - 1]) ||
    labels.some(label => !DNS_LABEL_RE.test(label))
  ) {
    return false;
  }
  const port = portString ? Number(portString) : 443;
  if (port > 65535 || (portString && port === 443)) return false;
  return !parts.slice(1).some(part => !PATH_PART_RE.test(part) || part === '.' || part === '..');
}

function isValidBrowserRootSnapshot(snap: Record<string, unknown>): boolean {
  if (
    snap.schema_version !== 'clearproof-root-snapshot-v1' ||
    snap.proof_profile !== 'clearproof-credential-v1' ||
    typeof snap.tenant_id !== 'string' ||
    !OPAQUE_ID_RE.test(snap.tenant_id) ||
    !isSafePositiveInt(snap.chain_id) ||
    typeof snap.registry_address !== 'string' ||
    !ADDRESS_RE.test(snap.registry_address) ||
    snap.registry_address === ZERO_ADDRESS ||
    typeof snap.kind !== 'string' ||
    !VALID_ROOT_KINDS.has(snap.kind) ||
    !isFieldElementString(snap.root) ||
    !isSafePositiveInt(snap.tree_depth) ||
    snap.tree_depth > 32 ||
    typeof snap.source_digest !== 'string' ||
    !HEX32_RE.test(snap.source_digest) ||
    !isSafePositiveInt(snap.revision) ||
    !isSafeNonNegativeInt(snap.issued_at) ||
    !isSafePositiveInt(snap.expires_at) ||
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
    !isSafePositiveInt(chainId) ||
    typeof registryAddress !== 'string' ||
    !ADDRESS_RE.test(registryAddress) ||
    registryAddress === ZERO_ADDRESS ||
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
      !Object.keys(raw).every(key => ROOT_AUTHORITY_KEYS.has(key)) ||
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
      !isSafeNonNegativeInt(raw.not_before) ||
      !isSafePositiveInt(raw.not_after) ||
      raw.not_after <= raw.not_before
    ) {
      return null;
    }
    const compromisedAt = Object.prototype.hasOwnProperty.call(raw, 'compromised_at') ? raw.compromised_at : null;
    if (compromisedAt !== null && !isSafeNonNegativeInt(compromisedAt)) return null;
    const issuerDids = Object.prototype.hasOwnProperty.call(raw, 'issuer_dids') ? raw.issuer_dids : [];
    if (
      !Array.isArray(issuerDids) ||
      issuerDids.length > 256 ||
      !issuerDids.every(isCanonicalDidWeb) ||
      new Set(issuerDids).size !== issuerDids.length
    ) {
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
  reviewAt: number,
): Promise<{ valid: boolean; validSigners: number; root: string | null; snapshotDigest: string | null; reasons: string[] }> {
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
    return { valid: false, validSigners: 0, root: null, snapshotDigest: null, reasons: ['malformed_bundle'] };
  }
  const snap = normalizeBrowserRootSnapshot(bundle.snapshot);
  if (!isValidBrowserRootSnapshot(snap)) {
    return { valid: false, validSigners: 0, root: null, snapshotDigest: null, reasons: ['malformed_snapshot'] };
  }
  if (
    snap.tenant_id !== parsedPolicy.tenantId ||
    snap.chain_id !== parsedPolicy.chainId ||
    snap.registry_address !== parsedPolicy.registryAddress ||
    snap.kind !== parsedPolicy.kind
  ) {
    return { valid: false, validSigners: 0, root: null, snapshotDigest: null, reasons: ['scope_mismatch'] };
  }
  const issuedAt = snap.issued_at as number;
  const expiresAt = snap.expires_at as number;
  if (!(issuedAt <= now && now < expiresAt) || now - issuedAt > parsedPolicy.maxStalenessSeconds) {
    return { valid: false, validSigners: 0, root: null, snapshotDigest: null, reasons: ['stale_or_expired_snapshot'] };
  }
  let canonicalSnapBytes: Uint8Array<ArrayBuffer>;
  try {
    canonicalSnapBytes = encoder.encode(canonicalJsonString(snap));
  } catch {
    return { valid: false, validSigners: 0, root: null, snapshotDigest: null, reasons: ['noncanonical_snapshot'] };
  }
  if (!Object.keys(snap).every(key => ROOT_SNAPSHOT_KEYS.has(key))) {
    return { valid: false, validSigners: 0, root: null, snapshotDigest: null, reasons: ['malformed_snapshot'] };
  }
  const signingMessage = concatBytes(encoder.encode('clearproof/root-approval/v1\0'), canonicalSnapBytes);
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
      !isSafeNonNegativeInt(att.signed_at)
    ) {
      return { valid: false, validSigners, root: null, snapshotDigest: null, reasons: ['malformed_attestation'] };
    }
    if (seenKeys.has(att.key_id)) {
      return { valid: false, validSigners, root: null, snapshotDigest: null, reasons: ['duplicate_operator_attestation'] };
    }
    seenKeys.add(att.key_id);
    const auth = parsedPolicy.authByKey.get(att.key_id);
    // `signed_at` is outside the Ed25519 signature (anyone can rewrite it), so it is informational
    // only. Authority validity is judged against the signed snapshot's `issued_at` and the verifier clock.
    if (
      !auth ||
      !(auth.notBefore <= issuedAt && now < auth.notAfter) ||
      (auth.compromisedAt !== null && auth.compromisedAt <= reviewAt) ||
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
    return { valid: false, validSigners, root: null, snapshotDigest: null, reasons: ['insufficient_quorum'] };
  }
  const snapshotDigest = await sha256Hex(concatBytes(encoder.encode('clearproof/root-snapshot/v1\0'), canonicalSnapBytes));
  return { valid: true, validSigners, root: snap.root as string, snapshotDigest, reasons: [] };
}

/**
 * Pure WebCrypto offline verifier for a single N-of-M root quorum bundle (`clearproof-root-quorum-v1`).
 * Matches Python `src/protocol/root_quorum.py` and `@clearproof/proof` `verifyRootQuorumOffline` byte-for-byte.
 */
export async function verifyRootQuorumInBrowser(
  bundleJson: string,
  policyJson: string,
  now: number,
  verifiedAt?: number,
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
  const reviewAt = verifiedAt === undefined ? now : verifiedAt;
  if (!isSafeNonNegativeInt(reviewAt) || reviewAt < now) return done(false, 0, 0, null, ['invalid_clock']);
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
  const res = await verifyParsedQuorumBundle(bundle, parsedPolicy, now, reviewAt);
  return done(res.valid, res.validSigners, parsedPolicy.threshold, res.root, res.reasons);
}

/**
 * Pure WebCrypto offline reconciler for candidate N-of-M root quorum bundles.
 * Halts fail-closed (`quorum_disagreement`) whenever distinct valid operator quorums sign conflicting
 * canonical snapshots (`clearproof/root-snapshot/v1` digest).
 */
export async function reconcileRootQuorumInBrowser(
  bundlesJson: string,
  policyJson: string,
  now: number,
  verifiedAt?: number,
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
  const reviewAt = verifiedAt === undefined ? now : verifiedAt;
  if (!isSafeNonNegativeInt(reviewAt) || reviewAt < now) return done(false, 0, 0, null, [], ['invalid_clock']);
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
  const slots = new Set<string>();
  const digests = new Set<string>();
  const roots = new Set<string>();
  let minSigners = Number.MAX_SAFE_INTEGER;
  for (const bundle of bundles) {
    const res = await verifyParsedQuorumBundle(bundle, parsedPolicy, now, reviewAt);
    if (!res.valid || res.root === null || res.snapshotDigest === null) {
      return done(false, res.validSigners, parsedPolicy.threshold, null, [], res.reasons);
    }
    const snap = normalizeBrowserRootSnapshot((bundle as { snapshot: Record<string, unknown> }).snapshot);
    slots.add(
      `${snap.kind}|${snap.chain_id}|${snap.registry_address}|${typeof snap.issuer_did === 'string' ? snap.issuer_did : ''}|${snap.revision}`,
    );
    digests.add(res.snapshotDigest);
    roots.add(res.root);
    minSigners = Math.min(minSigners, res.validSigners);
  }
  if (slots.size > 1) {
    return done(false, minSigners, parsedPolicy.threshold, null, [], ['mixed_scope_or_revision']);
  }
  if (digests.size > 1) {
    return done(false, minSigners, parsedPolicy.threshold, null, [...roots].sort(), ['quorum_disagreement']);
  }
  return done(true, minSigners, parsedPolicy.threshold, [...roots][0], [], []);
}
