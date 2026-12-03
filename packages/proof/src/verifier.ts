import * as snarkjs from 'snarkjs';
import { promises as fs } from 'fs';
import type { VerifyResult } from './types.js';
import { isFieldElementArray } from './field.js';
import { decodeJurisdiction, thresholdsMatchJurisdiction, jurisdictionMatchesVASP as thresholdsJurisdictionMatchesVASP } from './thresholds.js';

/** Public signal count of the legacy `circuits/compliance.circom` profile. */
export const LEGACY_PUBLIC_SIGNAL_COUNT = 16;

/**
 * Verify a Groth16 ZK proof against the verification key.
 *
 * Reads the verification key from disk and delegates to
 * snarkjs.groth16.verify. Interprets the circuit's public outputs:
 *   - publicSignals[0] = is_compliant (1 = compliant)
 *   - publicSignals[1] = sar_review_flag (1 = needs SAR review)
 *
 * Those outputs are only reported for an accepted proof: `isCompliant` is
 * false and `sarReviewFlag` is null whenever `valid` is false. Signal arrays
 * that are not exactly 16 canonical field-element strings are rejected before
 * snarkjs runs (`invalid_signal_count` / `malformed_public_signals`).
 *
 * A cryptographically valid proof is not on its own a compliant one. The
 * circuit takes tier2/3/4_threshold (signals 8-10) as *unconstrained* public
 * inputs, so the prover chooses them: without checking them against a table
 * the verifier controls, a prover can submit an arbitrarily high
 * tier2_threshold and land any amount in tier 1, defeating both the tier
 * attestation and the SAR review flag. `valid` therefore reflects the pairing
 * check, threshold binding, and (when `expectedJurisdiction` is provided)
 * jurisdiction verification, mirroring ComplianceRegistry.verifyAndRecord.
 *
 * @param proof         - The Groth16 proof object
 * @param publicSignals - Array of public signal strings from the prover
 * @param vkeyPath      - Path to the verification key JSON file
 * @param expectedJurisdiction - Expected jurisdiction code for the VASP (optional)
 * @returns Verification result with compliance interpretation
 */
export async function verifyProof(
  proof: object,
  publicSignals: string[],
  vkeyPath: string,
  expectedJurisdiction?: string
): Promise<VerifyResult> {
  // Reject malformed input before snarkjs or BigInt() can throw on it.
  const shapeReason = !Array.isArray(publicSignals) || publicSignals.length !== LEGACY_PUBLIC_SIGNAL_COUNT
    ? 'invalid_signal_count'
    : !isFieldElementArray(publicSignals) ? 'malformed_public_signals' : null;
  if (shapeReason !== null) {
    return {
      valid: false,
      proofValid: false,
      thresholdsBound: false,
      jurisdictionMatchesVASP: expectedJurisdiction ? false : null,
      jurisdiction: null,
      rejectionReasons: [shapeReason],
      isCompliant: false,
      sarReviewFlag: null,
      publicSignals,
    };
  }

  const vkey = JSON.parse(await fs.readFile(vkeyPath, 'utf-8'));
  const proofValid = await snarkjs.groth16.verify(vkey, publicSignals, proof);

  const thresholdsBound = thresholdsMatchJurisdiction(publicSignals);
  const jurisdictionMatchesVASP = expectedJurisdiction
    ? thresholdsJurisdictionMatchesVASP(publicSignals, expectedJurisdiction)
    : null; // Missing expected jurisdiction is unverified, not a match.

  const rejectionReasons: string[] = [];
  if (!proofValid) rejectionReasons.push('groth16_invalid');
  if (!thresholdsBound) rejectionReasons.push('threshold_mismatch');
  if (jurisdictionMatchesVASP === false) rejectionReasons.push('jurisdiction_mismatch');

  const valid = proofValid && thresholdsBound && jurisdictionMatchesVASP !== false;
  return {
    valid,
    proofValid,
    thresholdsBound,
    jurisdictionMatchesVASP,
    jurisdiction: decodeJurisdiction(publicSignals[6]),
    rejectionReasons,
    // Circuit outputs mean nothing unless the proof is accepted.
    isCompliant: valid && publicSignals[0] === '1',
    sarReviewFlag: valid ? publicSignals[1] === '1' : null,
    publicSignals,
  };
}
