---
title: Smart Contracts
category: concepts
order: 4
cli-topic: contracts
---

# Smart Contracts

The project includes two sets of EVM contracts. The **pilot contracts** verify and mirror current `pilot-transfer-v3` proofs; they exist in source and are tested locally, but are **not deployed** to any shared network. A testnet-only deploy script exists; no deployment made with it is recorded. The **legacy contracts** serve the 16-signal demo profile; the Sepolia addresses below are historical testnet records of those. None of these contracts has been independently audited.

## Pilot contracts (source, not deployed)

**PilotGroth16Verifier** checks the eight-signal pilot proof against a verification key and artifact manifest digest fixed at construction. It reports `proofProfile` as `pilot-transfer-v3` and `assurance` as `development-unapproved`. Pairing alone does not reconstruct the transfer statement, check current state or consume a nullifier.

**PilotCurrentRegistry** publishes tenant checkpoints (revisioned heads for issuance, issuers, sanctions, credential, policy, valuation, participants and authorization) and statement bindings from one assigned publisher per tenant. `inspect` is a read-only call that checks a proof against a published statement, including the chain ID, the registry's own address and the expiry. It then mirrors receipts that PostgreSQL has already consumed. It cannot create an authorization, and it cannot detect a publisher that lies about private records. See the [registry trust boundary](https://github.com/repfigit/clearproof/blob/main/docs/internal/PILOT_CURRENT_REGISTRY.md).

**PilotRootCheckpoint** records current root approvals (signed snapshot digest, root, approval revision and validity) from one assigned publisher per tenant, independently of the registry.

**PilotGroth16VerifierBLS** implements the Apache-2.0 eight-signal `pilot-transfer-v3` Groth16 verifier over BLS12-381 using EIP-2537 precompiles (`0x0b`–`0x10`) and curve-agnostic `IPilotBytesVerifier.verifyProofBytes` encoding (`256`-byte `A||B||C` proof payload).

**PilotVerifierRouter** provides timelocked, codehash-pinned cryptographic agility across eight-signal verifiers (both BN254 `IPilotGroth16Verifier` and curve-agnostic `IPilotBytesVerifier` such as BLS12-381), with 24-hour retirement grace windows and an immediate emergency kill switch.

**PilotQuorumCheckpoint** enforces N-of-M independent operator attestations on-chain per tenant and root kind, automatically halting fail-closed on conflicting operator roots until an explicit admin reset.

**PilotGovernedRegistry** mirrors `pilot-transfer-v3` statements and receipts while routing cryptographic verification through `PilotVerifierRouter` (supporting BN254 and BLS12-381 selectors) and validating active roots against `PilotQuorumCheckpoint` (leaving `PilotCurrentRegistry` untouched).

### Deploying the pilot contracts to a testnet

`make deploy-pilot NETWORK=<name>` runs `packages/contracts/scripts/deploy-pilot.ts`, which deploys the three baseline pilot contracts to a local Hardhat network or to a network listed as a testnet in `scripts/networks.ts`. For the governed crypto-agile stack (`PilotVerifierRouter`, `PilotQuorumCheckpoint`, `PilotGovernedRegistry`), run `packages/contracts/scripts/deploy-pilot-governed.ts` against a local or testnet network. Both scripts refuse every other network and have no override, because the verifier keys are `development-unapproved`. The repository records no pilot deployment, and running either script does not make one audited or production-ready.

The admin of each contract must be given explicitly; the deployer account is not used for a privileged role unless a local-only flag is set. The verification key comes from an artifact bundle whose manifest digest you supply as a reviewed pin. After a typed confirmation the script writes `packages/contracts/deployments/<network>-pilot.json` with the addresses, constructor arguments, transaction hashes, block numbers, runtime code hashes, proof profile, assurance value, key digests and git commit. Running it again resumes an interrupted deployment or checks the manifest against the chain; it does not redeploy recorded contracts or overwrite a manifest that does not match. Publishers are assigned afterwards by each admin with `setPublisher`. The variables are listed in the script header.

## Legacy contracts: historical Sepolia deployment (July 20, 2026)

The July 20, 2026 manifest in `packages/contracts/deployments/sepolia.json` is a historical record of the legacy 16-signal demo. It is not a 0.10.0 deployment. The deployed registry has no `VerifierRouter`, and the current contract source is not applied to these addresses. Bytecode was present at all five on September 5, 2026.

| Contract | Sepolia address |
| --- | --- |
| Groth16Verifier | [0x6F8e6f64C5601Eb25716f45C78c9B7C9c0bde8EA](https://sepolia.etherscan.io/address/0x6F8e6f64C5601Eb25716f45C78c9B7C9c0bde8EA#code) |
| VASPRegistry | [0x99FE2813FD9D66Df43d1ce37d39341F5A7a557F0](https://sepolia.etherscan.io/address/0x99FE2813FD9D66Df43d1ce37d39341F5A7a557F0#code) |
| SanctionsOracle | [0x2822db7e67E1152a9cC81E44Df2182CA4662c7a2](https://sepolia.etherscan.io/address/0x2822db7e67E1152a9cC81E44Df2182CA4662c7a2#code) |
| ComplianceRegistry | [0x941F7f188843279C03D1960821B4332A40e806F7](https://sepolia.etherscan.io/address/0x941F7f188843279C03D1960821B4332A40e806F7#code) |
| SanctionsRootRelay | [0x911d8244F3b63a40040862dB0CC285A753036F87](https://sepolia.etherscan.io/address/0x911d8244F3b63a40040862dB0CC285A753036F87#code) |

## Groth16Verifier

Checks cryptographic proof validity against its verification key. That check alone does not establish source authenticity, current state, legal compliance or authorization to execute a transfer. Verifiers and artifacts must match the intended proof version.

## ComplianceRegistry

The development registry coordinates proof acceptance with other contracts. Its source checks duplicate transfer records, dependency pause/freshness, active VASP and submitting wallet, chain/contract domain, expiry and future timestamps, sanctions/issuer roots, transfer reference, configured thresholds, revocation and nullifier use. The current development code routes cryptographic verification through a versioned verifier router and configured selector.

Successful acceptance records the proof and consumes a nullifier. Read-only cryptographic verification in an SDK is a different operation. A recorded proof is not itself evidence of successful transfer settlement.

## VASPRegistry

Stores registered VASPs, authorized submitting wallets, jurisdictions, discovery endpoints and the issuer Merkle root. Registration and directory metadata must be interpreted under an explicit trust policy; they do not independently establish licensing or factual credential validity.

## SanctionsOracle

Stores a current root, update time, leaf count and bounded history. Controls include a one-hour update cooldown, a configured staleness window and a leaf-count floor. The history is a ring of up to 1,000 records, not a complete long-term evidence archive.

## SanctionsRootRelay

Forwards authorized root updates to the oracle. A local tree rebuild is not evidence that every intended chain received its update.

## Development

```bash
cd packages/contracts
npx hardhat compile
npx hardhat test
```

Use the ABI and deployment configuration for your exact target. Existing testnet addresses must not be represented as an independently audited production release.
