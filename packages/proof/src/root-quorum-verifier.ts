/** Pure-TypeScript offline verifier and digest-based reconciler for N-of-M root quorum bundles. */
import { canonicalBytes, recordDigest } from './canonical.js';
import {
  HEX32_RE,
  derivedKeyId,
  isNonNegativeSafeInt,
  isPlainObject,
  isPositiveSafeInt,
  verifyEd25519Hex,
} from './verifier-primitives.js';

const VALID_ROOT_KINDS: ReadonlySet<string> = new Set(['issuance-root', 'issuer-root', 'sanctions-root']);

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
 * Compares full canonical snapshot digests (`clearproof/root-snapshot/v1`), matching Python
 * `reconcile_quorum_candidates`, so conflicting metadata (such as different `expires_at` or `revision`
 * for the same `root`) also triggers `quorum_disagreement`.
 */
export function reconcileRootQuorumOffline(
  bundles: unknown,
  policy: unknown,
  now: number,
): OfflineRootQuorumReconcileResult {
  if (!Array.isArray(bundles) || bundles.length === 0) {
    return { valid: false, root: null, conflictingRoots: [], reasons: ['empty_bundles'] };
  }
  const slots = new Set<string>();
  const digests = new Set<string>();
  const roots = new Set<string>();
  for (const bundle of bundles) {
    const res = verifyRootQuorumOffline(bundle, policy, now);
    if (!res.valid || res.root === null) {
      return { valid: false, root: null, conflictingRoots: [], reasons: res.reasons };
    }
    const snap = (bundle as { snapshot: Record<string, unknown> }).snapshot;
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
