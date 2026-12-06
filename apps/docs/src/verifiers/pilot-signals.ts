/** Browser-safe inspector for `pilot-transfer-v3` 8-signal statements. */

export const BN254_SCALAR_MODULUS = BigInt(
  '21888242871839275222246405745257275088548364400416034343698204186575808495617',
);

/** Canonical decimal BN254 scalar: no sign, no leading zeros, below the modulus. */
export function isFieldElementString(value: unknown): value is string {
  return typeof value === 'string' && /^(0|[1-9][0-9]{0,77})$/.test(value) && BigInt(value) < BN254_SCALAR_MODULUS;
}

export const PILOT_V3_SIGNAL_COUNT = 8;
export const PILOT_PROOF_LIFETIME_SECONDS = 300;

const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);
const MAX_ADDRESS_BIGINT = BigInt(1) << BigInt(160);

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
