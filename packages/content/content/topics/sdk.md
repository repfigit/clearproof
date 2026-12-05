---
title: TypeScript SDK
category: reference
order: 6
cli-topic: sdk
---

# TypeScript SDK

`@clearproof/proof` provides pure-TypeScript offline verifiers (`verifyPilotProof`, `verifySupervisorPackOffline`, TRP-v3 bilateral verifiers) and API clients for the current `pilot-transfer-v3` profile, local proof generation and verification for the legacy 16-signal profile, and counterparty discovery. Published version: **0.10.0**, checked December 3, 2026. It includes the pilot functions and the legacy 16-signal functions described below. Confirm the installed version before using its types.

## Installation

```bash
npm install @clearproof/proof@0.10.0
```

## Current pilot: read-only inspection

```typescript
import { inspectCurrentProof } from '@clearproof/proof';

// Exact JSON bytes from a protected input file: target_id, credential_id,
// proof_json and the eight public_signals of pilot-transfer-v3.
async function inspect(origin: string, token: string, input: Uint8Array) {
  const report = await inspectCurrentProof(origin, token, input);
  return {
    paired: report.cryptographic_valid,
    artifactManifest: report.manifest_digest,
    consumed: report.authorization_consumed, // always false on this path
  };
}
```

The operator configures the API target, current roots, policy, artifacts and tenant. The bearer principal needs `proof:inspect` and `evidence:decrypt`; input cannot select another tenant or replace trust. The client checks the returned schema and profile. Pairing and current-state checks happen on the selected server; this client is not an independent local verifier. A successful inspection does not consume authorization or establish counterparty acceptance.

Use the [complete local pilot](/docs/quickstart#current-profile-complete-local-pilot) to exercise generation, encrypted storage, observation and historical review with synthetic data. The [quick verification example](/docs/quickstart#legacy-demo-quick-verification-example) requires only Node and uses an explicitly historical legacy fixture.

## Pilot functions

| Function | Purpose |
| --- | --- |
| `inspectCurrentProof` | Read-only inspection of a `pilot-transfer-v3` proof through the authenticated API |
| `authorizeCurrentProof` | Request consumption of one authorization; returns the receipt |
| `createObservation`, `readObservation`, `listObservations`, `reportObservationCohort` | Non-authorizing observations and cohort reports |
| `PILOT_AND_WALLET_ROUTES`, `GET_PILOT_AND_WALLET_ROUTES`, `resolveReportPath`, `reportEndpoint`, `requestPilotApi`, `requestReport` | Published `readonly` route-template list covering all 50 authenticated `/pilot/*` and `/wallet/ownership/*` endpoints (`ReportPath`), safe path-template resolver, origin-validated URL builder, and bounded GET/POST API clients |
| `upsertTrustProfile`, `readTrustProfile`, `createTransferSession`, `readTransferSession`, `submitProofJob`, `listProofJobs`, `getProofJob`, `cancelProofJob`, `retryProofJob` | Typed pilot API clients for trust profiles, encrypted transfer sessions, and async proof job lifecycle |
| `activatePolicy`, `exportEvidenceBundle`, `sendBilateralEvidence`, `probeBilateralPeer`, `appendAuditEntry`, `verifyAuditChain`, `exportSupervisorPack`, `publishQuorumRoots`, `getQuorumRootStatus`, `rescreenSanctionsDelta` | Typed clients for policy activation, reviewer evidence export, live TRP-v3 bilateral delivery & probing, WORM audit chains & FATF supervisor pack export, N-of-M quorum root publication & status, and sanctions delta re-screening |
| `createTenantApiKey`, `listTenantApiKeys`, `revokeTenantApiKey`, `rotateTenantApiKey`, `getPilotUsage`, `getPilotReadiness` | Typed clients for multi-tenant API key administration, usage metering, and capability readiness |
| `parsePilotPublicSignals`, `verifyPilotProof`, `pilotVerificationKeySha256`, `verifySupervisorPackOffline`, `verifyWormCheckpointOffline`, `verifyBilateralRequestOffline`, `verifyBilateralResponseOffline`, `verifyRootQuorumOffline`, `reconcileRootQuorumOffline`, `rootKeyId` | Pure-TypeScript offline verifiers for `pilot-transfer-v3` Groth16 proofs, Ed25519-signed FATF supervisor packs, TRP-v3 bilateral messages, and N-of-M multi-operator root quorums (byte-for-byte parity with Python) |
| `parseCaip19Asset`, `isNativeEvmAsset`, `assetChainId`, `assetContractBigInt`, `NATIVE_EVM_ASSET_SENTINEL` | Canonical EVM CAIP-19 asset parsers for ERC-20 and native `slip44:60` gas assets (EIP-7528 sentinel projection) |
| `canonicalBytes`, `recordDigest` | Canonical encoding and domain-separated digests, matching the Python implementation |
| `walletOwnershipSigningMessage`, `siweWalletOwnershipMessage` | Validate a wallet ownership challenge against retained context and return the exact EIP-4361 / v1 text to sign |

These use server-selected trust: the API owns current roots, policy and consumption. The client validates response shape and profile (`pilot-transfer-v3`) but does not independently establish current state.

`verifyPilotProof` fails closed: `now`, `expectedChainId` and `expectedRegistry` are required (missing values are rejected as `missing_now`, `missing_expected_chain_id` and `missing_expected_registry`), the verification key must be a Groth16 `bn128` key with 8 public inputs, and `expectedVkeySha256` (from `pilotVerificationKeySha256`) pins the trusted key. For v2 (SIWE) wallet challenges, `walletOwnershipSigningMessage` requires `expected.siweDomain` and checks the resource against the retained credential.

## Legacy proof API

```typescript
import { generateProof, verifyProof, type ComplianceInput } from '@clearproof/proof';

// Supply a complete, authenticated input with witnesses matching your circuit.
async function evaluate(input: ComplianceInput, wasm: string, zkey: string, vkey: string) {
  const generated = await generateProof(input, wasm, zkey);
  const verified = await verifyProof(generated.proof, generated.publicSignals, vkey);
  return { generated, verified };
}
```

The caller supplies compatible artifacts. The SDK maps camelCase fields to Circom signal names; it does not create issuer or sanctions witnesses for you. Field encodings, amount units and public-signal ordering must match the exact proof version.

`verified.proofValid` is the Groth16 pairing result. `verified.valid` additionally requires the public thresholds to match the verifier's jurisdiction table. `isCompliant` and `sarReviewFlag` interpret circuit outputs only when `valid` is true (`isCompliant` is `false` and `sarReviewFlag` is `null` otherwise; `rejectionReasons` explains why). Expected jurisdiction, current registry acceptance, policy authorization, freshness, revocation, domain and replay checks remain separate. None establishes legal compliance.

## Discovery

`discoverVASP(domain)` and `supportsChain(domain, chainId)` read self-declared well-known metadata. A domain response is not independent issuer/VASP authorization. Python and TypeScript discovery compatibility and destination/key validation are active hardening work.

## Input and privacy limitations

The current SDK validates selected fields, including proof expiry relative to the transfer timestamp and a nonzero credential nullifier. A zero domain chain ID currently emits a warning; it is not a safe production configuration.

Do not log complete witnesses or sensitive proof metadata. Use the installed package's declarations for exact types and dependencies, and review [status](/docs/status) before integration.
