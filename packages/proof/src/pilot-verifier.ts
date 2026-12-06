/** Barrel re-export for pure-TypeScript offline verifiers (`pilot-transfer-v3`, supervisor packs, TRP-v3, root quorums). */
export type { OfflineVerificationResult } from './verifier-primitives.js';

export {
  parsePilotPublicSignals,
  pilotVerificationKeySha256,
  verifyPilotProof,
} from './pilot-proof-verifier.js';
export type {
  PilotPublicSignals,
  PilotVerifyOptions,
  PilotVerifyResult,
} from './pilot-proof-verifier.js';

export {
  FORBIDDEN_SUPERVISOR_KEYS,
  GENESIS_WORM_HASH,
  computeWormEntryHash,
  containsForbiddenSupervisorKeys,
  verifySupervisorPackOffline,
  verifyWormCheckpointOffline,
  wormCheckpointKeyId,
} from './supervisor-pack-verifier.js';
export type { WormAuditEntryHashInput } from './supervisor-pack-verifier.js';

export {
  bilateralKeyId,
  verifyBilateralRequestOffline,
  verifyBilateralResponseOffline,
} from './bilateral-verifier.js';
export type {
  BilateralRequestVerifyOptions,
  BilateralResponseVerifyOptions,
} from './bilateral-verifier.js';

export {
  reconcileRootQuorumOffline,
  rootKeyId,
  verifyRootQuorumOffline,
} from './root-quorum-verifier.js';
export type {
  OfflineRootQuorumReconcileResult,
  OfflineRootQuorumResult,
} from './root-quorum-verifier.js';
