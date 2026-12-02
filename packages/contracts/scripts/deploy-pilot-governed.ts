// SPDX-License-Identifier: Apache-2.0
/**
 * Deploy the governed pilot-transfer-v3 contract stack:
 *   1. PilotVerifierRouter (timelocked, codehash-pinned BN254 + curve-agnostic bytes router)
 *   2. PilotQuorumCheckpoint (on-chain N-of-M root quorum with automatic disagreement halt)
 *   3. PilotGovernedRegistry (delegates verification to router and roots to quorum checkpoint)
 *
 * Testnets and local Hardhat networks only; mainnets are unconditionally rejected.
 */

import fs from "node:fs";
import path from "node:path";

export const PILOT_GOVERNED_MANIFEST_SCHEMA = "clearproof-pilot-governed-deployment-v1";
export const PILOT_GOVERNED_CONTRACTS = [
  "PilotVerifierRouter",
  "PilotQuorumCheckpoint",
  "PilotGovernedRegistry",
] as const;

const MAINNET_CHAIN_IDS = new Set([1, 10, 137, 8453, 42161, 43114, 59144, 534352]);

export interface GovernedDeploymentManifest {
  schema: typeof PILOT_GOVERNED_MANIFEST_SCHEMA;
  network: string;
  chainId: string;
  admin: string;
  minTimelockSeconds: number;
  contracts: {
    PilotVerifierRouter: string;
    PilotQuorumCheckpoint: string;
    PilotGovernedRegistry: string;
  };
}

export async function deployPilotGoverned(
  ethersLib: typeof import("hardhat").ethers,
  options: {
    networkName: string;
    admin?: string;
    minTimelockSeconds?: number;
    manifestOutPath?: string;
  }
): Promise<GovernedDeploymentManifest> {
  const network = await ethersLib.provider.getNetwork();
  const chainId = Number(network.chainId);
  if (MAINNET_CHAIN_IDS.has(chainId) || options.networkName.toLowerCase().includes("mainnet")) {
    throw new Error(`Refusing governed pilot deployment to mainnet "${options.networkName}" (chain ${chainId})`);
  }
  const [deployer] = await ethersLib.getSigners();
  const admin = options.admin ?? deployer.address;
  const minTimelockSeconds = options.minTimelockSeconds ?? 3600;
  if (!Number.isSafeInteger(minTimelockSeconds) || minTimelockSeconds <= 0) {
    throw new Error("minTimelockSeconds must be a positive integer");
  }

  const Router = await ethersLib.getContractFactory("PilotVerifierRouter", deployer);
  const router = await Router.deploy(admin, minTimelockSeconds);
  await router.waitForDeployment();
  const routerAddr = await router.getAddress();

  const Quorum = await ethersLib.getContractFactory("PilotQuorumCheckpoint", deployer);
  const quorum = await Quorum.deploy(admin);
  await quorum.waitForDeployment();
  const quorumAddr = await quorum.getAddress();

  const Registry = await ethersLib.getContractFactory("PilotGovernedRegistry", deployer);
  const registry = await Registry.deploy(admin, routerAddr, quorumAddr);
  await registry.waitForDeployment();
  const registryAddr = await registry.getAddress();

  const manifest: GovernedDeploymentManifest = {
    schema: PILOT_GOVERNED_MANIFEST_SCHEMA,
    network: options.networkName,
    chainId: String(chainId),
    admin,
    minTimelockSeconds,
    contracts: {
      PilotVerifierRouter: routerAddr,
      PilotQuorumCheckpoint: quorumAddr,
      PilotGovernedRegistry: registryAddr,
    },
  };
  if (options.manifestOutPath) {
    fs.mkdirSync(path.dirname(options.manifestOutPath), { recursive: true });
    fs.writeFileSync(options.manifestOutPath, JSON.stringify(manifest, null, 2) + "\n", "utf8");
  }
  return manifest;
}
