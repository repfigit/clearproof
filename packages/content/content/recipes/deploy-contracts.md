---
title: Deploy the Pilot Contracts to Sepolia
prereqs:
  - sepolia-rpc
  - funded-deployer
  - pilot-artifacts
estimated-time: 5 min
---

# Deploy the Pilot Contracts to Sepolia

`scripts/deploy-pilot.ts` deploys the `pilot-transfer-v3` contracts: `PilotGroth16Verifier`, `PilotCurrentRegistry` and `PilotRootCheckpoint`. It runs on testnets and local Hardhat networks only. The verifier embeds development-unapproved keys and nothing here is audited.

The legacy 16-signal contracts (`ComplianceRegistry`, `Groth16Verifier`, `SanctionsOracle`) and their deploy scripts were retired with the legacy profile and are no longer deployable from this repository.

Run the steps from the repository root, with testnet funds only.

## 1. Set environment variables

```bash:run
export SEPOLIA_RPC_URL="https://rpc.sepolia.org"
export DEPLOYER_PRIVATE_KEY="YOUR_DEPLOYER_PRIVATE_KEY"
export PILOT_REGISTRY_ADMIN="0xYOUR_REGISTRY_ADMIN"
export PILOT_CHECKPOINT_ADMIN="0xYOUR_CHECKPOINT_ADMIN"
export PILOT_ARTIFACTS_DIR="/absolute/development-artifacts/pilot"
export PILOT_MANIFEST_DIGEST="YOUR_REVIEWED_MANIFEST_DIGEST"
export CLEARPROOF_DEPLOYMENTS_DIR="$HOME/clearproof-deployments"
```

Expected: No output (variables set)

`PILOT_ARTIFACTS_DIR` names a bundle with `manifest.json` and its verification key; the script recomputes the manifest digest and refuses a mismatch. `CLEARPROOF_DEPLOYMENTS_DIR` is where the script writes `sepolia-pilot.json`.

## 2. Compile contracts

```bash:run
(cd packages/contracts && npx hardhat compile)
```

Expected: `Compiled N Solidity files successfully`, or `Nothing to compile` when the build is current

## 3. Deploy the contracts

This step is not run by `clearproof recipes --run`: the script waits for you to type `deploy` and sends several transactions. Run it yourself in the same shell as step 1.

```bash
make deploy-pilot NETWORK=sepolia
```

Expected: three contract addresses, written to `$CLEARPROOF_DEPLOYMENTS_DIR/sepolia-pilot.json` with their runtime code hashes. Run the command again to resume an interrupted deployment or to re-check a finished one against the chain. Each admin then calls `setPublisher(tenant, publisher)`.
