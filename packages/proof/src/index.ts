export { generateProof } from './prover.js';
export { canonicalBytes, recordDigest } from './canonical.js';
export { verifyProof, LEGACY_PUBLIC_SIGNAL_COUNT } from './verifier.js';
export { SCALAR_FIELD_MODULUS, isFieldElementString, isFieldElementArray } from './field.js';
export { discoverVASP, supportsChain, clearDiscoveryCache, DiscoveryClient, DiscoveryError, EgressPolicy } from './discovery.js';
export {
  JURISDICTION_THRESHOLDS,
  DEFAULT_THRESHOLDS,
  getThresholds,
  decodeJurisdiction,
  thresholdsMatchJurisdiction,
} from './thresholds.js';
export type { Thresholds } from './thresholds.js';
export type { ComplianceInput, ProofResult, VerifyResult } from './types.js';
export type { ClearproofDiscoveryInfo, DiscoveryOptions } from './discovery.js';

export { PILOT_AND_WALLET_ROUTES, reportEndpoint, requestReport } from './api-client.js';
export type { ReportPath } from './api-client.js';
export { inspectCurrentProof } from './current-inspection.js';
export type { CurrentInspectionRequest, CurrentInspectionReport } from './current-inspection.js';

export { createObservation, readObservation } from './observation.js';
export type { ObservationRequest, ObservationReport, ObservationReportV1, ObservationReportV2, ObservedPolicy } from './observation.js';

export { reportObservationCohort } from './observation-cohort.js';
export type { ObservationCohortRequest, ObservationCohortReport } from './observation-cohort.js';

export { listObservations } from './observation-page.js';
export type { ObservationPageRequest, ObservationPage } from './observation-page.js';

export {
  authorizeCurrentProof,
  PILOT_PUBLIC_SIGNAL_COUNT,
  AUTHORIZATION_NULLIFIER_INDEX,
  PROOF_EXPIRES_AT_INDEX,
} from './authorization.js';
export type { AuthorizationRequest, AuthorizationReceipt, AuthorizationReport } from './authorization.js';

export { walletOwnershipSigningMessage, siweWalletOwnershipMessage } from './wallet-ownership.js';
export type {
  WalletOwnershipChallenge,
  WalletOwnershipChallengeV2,
  AnyWalletOwnershipChallenge,
  WalletOwnershipCredential,
  ExpectedWalletOwnershipContext,
} from './wallet-ownership.js';

export {
  GENESIS_WORM_HASH,
  FORBIDDEN_SUPERVISOR_KEYS,
  parsePilotPublicSignals,
  verifyPilotProof,
  wormCheckpointKeyId,
  bilateralKeyId,
  computeWormEntryHash,
  containsForbiddenSupervisorKeys,
  verifyWormCheckpointOffline,
  verifySupervisorPackOffline,
  verifyBilateralRequestOffline,
  verifyBilateralResponseOffline,
} from './pilot-verifier.js';
export type {
  PilotPublicSignals,
  PilotVerifyOptions,
  PilotVerifyResult,
  WormAuditEntryHashInput,
  OfflineVerificationResult,
  BilateralRequestVerifyOptions,
  BilateralResponseVerifyOptions,
} from './pilot-verifier.js';
