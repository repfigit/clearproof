/** Pure-TypeScript offline Groth16 verifier for the 8-signal `pilot-transfer-v3` profile. */
import { createHash } from 'node:crypto';
import * as snarkjs from 'snarkjs';
import { canonicalBytes } from './canonical.js';
import { isFieldElementArray } from './field.js';
import {
  PILOT_PUBLIC_SIGNAL_COUNT,
  PILOT_SIGNAL_INDICES,
  PROFILE,
  PROOF_LIFETIME_SECONDS,
} from './generated-signals.js';
import { isNonNegativeSafeInt, isPlainObject, isPositiveSafeInt } from './verifier-primitives.js';

const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);
const MAX_ADDRESS_BIGINT = 1n << 160n;
const ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;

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
