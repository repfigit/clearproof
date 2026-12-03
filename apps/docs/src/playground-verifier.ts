/** Browser-safe verification helpers for the historical legacy 16-signal fixture. */

export const LEGACY_SIGNAL_COUNT = 16;

export const BN254_SCALAR_MODULUS = BigInt(
  '21888242871839275222246405745257275088548364400416034343698204186575808495617',
);

export const LEGACY_SIGNAL_LABELS: readonly string[] = [
  'is_compliant',
  'sar_review_flag',
  'sanctions_tree_root',
  'issuer_tree_root',
  'amount_tier',
  'transfer_timestamp',
  'jurisdiction_code',
  'credential_commitment',
  'tier2_threshold',
  'tier3_threshold',
  'tier4_threshold',
  'domain_chain_id',
  'domain_contract_hash',
  'transfer_id_hash',
  'credential_nullifier',
  'proof_expires_at',
];

const JURISDICTION_THRESHOLDS: Readonly<Record<string, { tier2: number; tier3: number; tier4: number }>> = {
  US: { tier2: 250, tier3: 3000, tier4: 10000 },
  EU: { tier2: 250, tier3: 1000, tier4: 10000 },
  SG: { tier2: 250, tier3: 1500, tier4: 10000 },
  AE: { tier2: 250, tier3: 1000, tier4: 10000 },
};

const DEFAULT_THRESHOLDS = { tier2: 250, tier3: 1000, tier4: 10000 };

export interface PlaygroundPreset {
  id: string;
  label: string;
  summary: string;
  mutate: (baseline: readonly string[]) => string[];
}

export const PLAYGROUND_PRESETS: readonly PlaygroundPreset[] = [
  {
    id: 'baseline',
    label: 'Original fixture',
    summary: 'Valid BN254 pairing, rejected by threshold policy (proves crypto validity != compliance).',
    mutate: baseline => [...baseline],
  },
  {
    id: 'tamper-domain',
    label: 'Tamper registry domain (+1)',
    summary: 'Mutates domain_contract_hash (signal 12) while keeping the original proof — pairing must reject.',
    mutate: baseline => {
      const next = [...baseline];
      next[12] = String(BigInt(next[12]) + BigInt(1));
      return next;
    },
  },
  {
    id: 'tamper-jurisdiction',
    label: 'Tamper jurisdiction (US -> EU)',
    summary: 'Mutates jurisdiction_code (signal 6) from 21843 ("US") to 17749 ("EU") — pairing must reject.',
    mutate: baseline => {
      const next = [...baseline];
      next[6] = '17749';
      return next;
    },
  },
  {
    id: 'tamper-tier',
    label: 'Tamper amount tier (2 -> 1)',
    summary: 'Mutates amount_tier (signal 4) from 2 to 1 — pairing must reject.',
    mutate: baseline => {
      const next = [...baseline];
      next[4] = '1';
      return next;
    },
  },
  {
    id: 'noncanonical-scalar',
    label: 'Overflow scalar (>= r)',
    summary: 'Sets domain_contract_hash to BN254 scalar modulus r — rejected before pairing runs.',
    mutate: baseline => {
      const next = [...baseline];
      next[12] = BN254_SCALAR_MODULUS.toString();
      return next;
    },
  },
];

export interface PlaygroundVerifyResult {
  schema_version: 'clearproof-browser-inspection-v1';
  scope: 'historical-legacy-fixture';
  assurance: 'development-unapproved';
  public_signal_count: number;
  verification_key_sha256: string;
  cryptographic_valid: boolean;
  policy_accepted: boolean;
  jurisdiction: string | null;
  rejection_reasons: string[];
  authorization_consumed: false;
  production_eligible: false;
  elapsed_ms: number;
}

export type PairingFn = (
  vkey: Record<string, unknown>,
  publicSignals: string[],
  proof: Record<string, unknown>,
) => Promise<boolean>;

export function isFieldElementString(value: unknown): value is string {
  return typeof value === 'string' && /^(0|[1-9][0-9]{0,77})$/.test(value) && BigInt(value) < BN254_SCALAR_MODULUS;
}

export function decodeJurisdiction(code: string): string | null {
  if (!isFieldElementString(code)) return null;
  const value = BigInt(code);
  if (value > BigInt(0xffff)) return null;
  const hi = Number((value >> BigInt(8)) & BigInt(0xff));
  const lo = Number(value & BigInt(0xff));
  const isUpper = (c: number) => c >= 0x41 && c <= 0x5a;
  return isUpper(hi) && isUpper(lo) ? String.fromCharCode(hi, lo) : null;
}

export function thresholdsMatchJurisdiction(publicSignals: readonly string[]): boolean {
  if (publicSignals.length !== LEGACY_SIGNAL_COUNT) return false;
  if (![6, 8, 9, 10].every(index => isFieldElementString(publicSignals[index]))) return false;
  const jurisdiction = decodeJurisdiction(publicSignals[6]);
  if (jurisdiction === null) return false;
  const expected = JURISDICTION_THRESHOLDS[jurisdiction] ?? DEFAULT_THRESHOLDS;
  return (
    BigInt(publicSignals[8]) === BigInt(expected.tier2) &&
    BigInt(publicSignals[9]) === BigInt(expected.tier3) &&
    BigInt(publicSignals[10]) === BigInt(expected.tier4)
  );
}

async function defaultPairing(
  vkey: Record<string, unknown>,
  publicSignals: string[],
  proof: Record<string, unknown>,
): Promise<boolean> {
  const snarkjs = await import('snarkjs');
  return Boolean(await snarkjs.groth16.verify(vkey, publicSignals, proof));
}

export async function verifyLegacyInBrowser(
  proof: Record<string, unknown>,
  publicSignals: string[],
  vkey: Record<string, unknown>,
  vkeySha256: string,
  pair: PairingFn = defaultPairing,
): Promise<PlaygroundVerifyResult> {
  const started = performance.now();
  const base = {
    schema_version: 'clearproof-browser-inspection-v1' as const,
    scope: 'historical-legacy-fixture' as const,
    assurance: 'development-unapproved' as const,
    public_signal_count: LEGACY_SIGNAL_COUNT,
    verification_key_sha256: vkeySha256,
    authorization_consumed: false as const,
    production_eligible: false as const,
  };

  const shapeReason =
    publicSignals.length !== LEGACY_SIGNAL_COUNT
      ? 'invalid_signal_count'
      : !publicSignals.every(isFieldElementString)
        ? 'malformed_public_signals'
        : null;

  if (shapeReason !== null) {
    return {
      ...base,
      cryptographic_valid: false,
      policy_accepted: false,
      jurisdiction: null,
      rejection_reasons: [shapeReason],
      elapsed_ms: Math.max(0, Math.round(performance.now() - started)),
    };
  }

  const cryptographicValid = await pair(vkey, publicSignals, proof);
  const thresholdsBound = thresholdsMatchJurisdiction(publicSignals);
  const rejectionReasons: string[] = [];
  if (!cryptographicValid) rejectionReasons.push('groth16_invalid');
  if (!thresholdsBound) rejectionReasons.push('threshold_mismatch');

  return {
    ...base,
    cryptographic_valid: cryptographicValid,
    policy_accepted: cryptographicValid && thresholdsBound,
    jurisdiction: decodeJurisdiction(publicSignals[6]),
    rejection_reasons: rejectionReasons,
    elapsed_ms: Math.max(0, Math.round(performance.now() - started)),
  };
}
