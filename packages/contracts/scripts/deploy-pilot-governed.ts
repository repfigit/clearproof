// SPDX-License-Identifier: Apache-2.0
/**
 * Deploy the governed pilot-transfer-v3 contract stack:
 *   1. PilotVerifierRouter (timelocked, codehash-pinned BN254 + curve-agnostic bytes router)
 *   2. PilotQuorumCheckpoint (on-chain N-of-M root quorum with automatic disagreement halt)
 *   3. PilotGovernedRegistry (delegates verification to router and roots to quorum checkpoint)
 *
 * Network policy is shared with `pilot-deployment.ts` (`assertPilotNetwork`): only the local
 * Hardhat networks and `testnet: true` entries of `networks.ts`, and the RPC must report the
 * chain ID that name claims. There is no mainnet path or override.
 *
 * The admin must be explicit except on the local Hardhat networks, where it defaults to the
 * deployer. Before any transaction the plan is logged and the operator must type "deploy"
 * through `confirm`, unless `skipConfirm` is set.
 *
 * After deployment the admin must still configure the quorum, pin each tenant's issuer and
 * sanctions scopes (`PilotGovernedRegistry.setTenantScopes`) and allow router selectors
 * (`setSelectorAllowed`); this module sends no such transaction.
 */

import fs from "node:fs";
import path from "node:path";
import { ZeroAddress, getAddress, isAddress } from "ethers";
import { LOCAL_NETWORKS, assertPilotNetwork, pilotChainId } from "./pilot-deployment";

export const PILOT_GOVERNED_MANIFEST_SCHEMA = "clearproof-pilot-governed-deployment-v1";
export const PILOT_GOVERNED_CONTRACTS = [
  "PilotVerifierRouter",
  "PilotQuorumCheckpoint",
  "PilotGovernedRegistry",
] as const;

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

export interface GovernedDeployOptions {
  networkName: string;
  /** Required off the local Hardhat networks. */
  admin?: string;
  minTimelockSeconds?: number;
  manifestOutPath?: string;
  /** Asks the operator to type "deploy". Required unless `skipConfirm` is true. */
  confirm?: (prompt: string) => Promise<string>;
  skipConfirm?: boolean;
  log?: (line: string) => void;
}

function resolveAdmin(networkName: string, admin: string | undefined, deployer: string): string {
  if (admin === undefined || admin === "") {
    if (LOCAL_NETWORKS.includes(networkName)) return getAddress(deployer);
    throw new Error(
      `An explicit admin address is required for "${networkName}"; ` +
        "the deployer is used as admin only on the local Hardhat networks."
    );
  }
  if (!isAddress(admin) || getAddress(admin) === ZeroAddress) {
    throw new Error("admin must be a nonzero address");
  }
  return getAddress(admin);
}

export async function deployPilotGoverned(
  ethersLib: typeof import("hardhat").ethers,
  options: GovernedDeployOptions
): Promise<GovernedDeploymentManifest> {
  const log = options.log ?? (() => undefined);
  pilotChainId(options.networkName); // Refuse a disallowed network name before contacting its RPC endpoint.
  const network = await ethersLib.provider.getNetwork();
  assertPilotNetwork(options.networkName, BigInt(network.chainId));
  const chainId = Number(network.chainId);
  const [deployer] = await ethersLib.getSigners();
  if (!deployer) throw new Error(`No deployer account is configured for "${options.networkName}"`);
  const admin = resolveAdmin(options.networkName, options.admin, deployer.address);
  const minTimelockSeconds = options.minTimelockSeconds ?? 3600;
  if (!Number.isSafeInteger(minTimelockSeconds) || minTimelockSeconds <= 0) {
    throw new Error("minTimelockSeconds must be a positive integer");
  }

  log("Governed pilot deployment (development-unapproved)");
  log(`  network:   ${options.networkName} (chain ${chainId})`);
  log(`  deployer:  ${deployer.address}`);
  log(`  admin:     ${admin}`);
  log(`  timelock:  ${minTimelockSeconds}s`);
  log(`  contracts: ${PILOT_GOVERNED_CONTRACTS.join(", ")}`);
  if (!options.skipConfirm) {
    if (!options.confirm) {
      throw new Error("Aborted: no confirm callback was given and skipConfirm is not set; no transaction was sent.");
    }
    if ((await options.confirm('Type "deploy" to send these deployment transactions: ')).trim() !== "deploy") {
      throw new Error("Aborted: deployment was not confirmed; no transaction was sent.");
    }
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
