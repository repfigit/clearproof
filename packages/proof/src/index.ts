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

export {
  PILOT_AND_WALLET_ROUTES,
  GET_PILOT_AND_WALLET_ROUTES,
  resolveReportPath,
  reportEndpoint,
  requestPilotApi,
  requestReport,
} from './api-client.js';
export type { ReportPath, PilotApiRequestOptions } from './api-client.js';
export {
  upsertTrustProfile,
  readTrustProfile,
  createTransferSession,
  readTransferSession,
  submitProofJob,
  listProofJobs,
  getProofJob,
  cancelProofJob,
  retryProofJob,
  sendBilateralEvidence,
  probeBilateralPeer,
  appendAuditEntry,
  verifyAuditChain,
  exportSupervisorPack,
  exportEvidenceBundle,
  activatePolicy,
  publishQuorumRoots,
  getQuorumRootStatus,
  rescreenSanctionsDelta,
  createTenantApiKey,
  listTenantApiKeys,
  revokeTenantApiKey,
  rotateTenantApiKey,
  getPilotUsage,
  getPilotReadiness,
} from './pilot-clients.js';
export type { PilotClientContext } from './pilot-clients.js';
export {
  NATIVE_EVM_ASSET_SENTINEL,
  NATIVE_EVM_ASSET_SENTINEL_BIGINT,
  isNativeEvmAsset,
  parseCaip19Asset,
  assetChainId,
  assetContractBigInt,
} from './caip19.js';
export type { ParsedCaip19Asset } from './caip19.js';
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
  pilotVerificationKeySha256,
  wormCheckpointKeyId,
  bilateralKeyId,
  rootKeyId,
  computeWormEntryHash,
  containsForbiddenSupervisorKeys,
  verifyWormCheckpointOffline,
  verifySupervisorPackOffline,
  verifyBilateralRequestOffline,
  verifyBilateralResponseOffline,
  verifyRootQuorumOffline,
  reconcileRootQuorumOffline,
} from './pilot-verifier.js';
export type {
  PilotPublicSignals,
  PilotVerifyOptions,
  PilotVerifyResult,
  WormAuditEntryHashInput,
  OfflineVerificationResult,
  BilateralRequestVerifyOptions,
  BilateralResponseVerifyOptions,
  OfflineRootQuorumResult,
  OfflineRootQuorumReconcileResult,
} from './pilot-verifier.js';
