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
import { ZeroAddress, getAddress, getCreateAddress, isAddress, keccak256 } from "ethers";
import {
  LOCAL_NETWORKS,
  assertPilotNetwork,
  pilotChainId,
  withDeploymentLock,
  writeJsonAtomic,
} from "./pilot-deployment";

export const PILOT_GOVERNED_MANIFEST_SCHEMA = "clearproof-pilot-governed-deployment-v1";
export const PILOT_GOVERNED_CONTRACTS = [
  "PilotVerifierRouter",
  "PilotQuorumCheckpoint",
  "PilotGovernedRegistry",
] as const;
export type PilotGovernedContractName = (typeof PILOT_GOVERNED_CONTRACTS)[number];

export interface GovernedContractRecord {
  address: string;
  deployNonce?: number;
  deployTxHash?: string;
  blockNumber?: number;
  runtimeCodeHash?: string;
}

export interface GovernedDeploymentManifest {
  schema: typeof PILOT_GOVERNED_MANIFEST_SCHEMA;
  status?: "in-progress" | "complete";
  network: string;
  chainId: string;
  deployer?: string;
  admin: string;
  minTimelockSeconds: number;
  contracts: {
    PilotVerifierRouter: string;
    PilotQuorumCheckpoint: string;
    PilotGovernedRegistry: string;
  };
  deploymentRecords?: Partial<Record<PilotGovernedContractName, GovernedContractRecord>>;
}

export interface GovernedDeployOptions {
  networkName: string;
  /** Required off the local Hardhat networks. */
  admin?: string;
  minTimelockSeconds?: number;
  /** Durable manifest path; required for crash-safe pre-broadcast persistence and cross-process locking. */
  manifestOutPath: string;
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
  const manifestOutPath = options.manifestOutPath?.trim();
  if (!manifestOutPath) {
    throw new Error("manifestOutPath is required for crash-safe governed deployment persistence");
  }

  return await withDeploymentLock(`${manifestOutPath}.lock`, async (lock) => {
    let manifest: GovernedDeploymentManifest;
    if (fs.existsSync(manifestOutPath)) {
      const existing = JSON.parse(fs.readFileSync(manifestOutPath, "utf8")) as GovernedDeploymentManifest;
      if (
        existing.schema !== PILOT_GOVERNED_MANIFEST_SCHEMA ||
        existing.network !== options.networkName ||
        existing.chainId !== String(chainId) ||
        existing.admin !== admin ||
        existing.minTimelockSeconds !== minTimelockSeconds
      ) {
        throw new Error(
          `Existing governed deployment manifest ${manifestOutPath} does not match target parameters`
        );
      }
      if (existing.deployer && existing.deployer !== deployer.address) {
        throw new Error(
          `Existing governed deployment manifest ${manifestOutPath} was started by ${existing.deployer}; ` +
            `resume with that deployer (now ${deployer.address}).`
        );
      }
      manifest = {
        ...existing,
        deployer: existing.deployer ?? deployer.address,
        deploymentRecords: existing.deploymentRecords ?? {},
      };
    } else {
      manifest = {
        schema: PILOT_GOVERNED_MANIFEST_SCHEMA,
        status: "in-progress",
        network: options.networkName,
        chainId: String(chainId),
        deployer: deployer.address,
        admin,
        minTimelockSeconds,
        contracts: {
          PilotVerifierRouter: "",
          PilotQuorumCheckpoint: "",
          PilotGovernedRegistry: "",
        },
        deploymentRecords: {},
      };
    }

    const save = () => {
      writeJsonAtomic(manifestOutPath, manifest);
    };

    const finalize = async (name: PilotGovernedContractName, record: GovernedContractRecord) => {
      if (!record.deployTxHash) {
        const code = await ethersLib.provider.getCode(record.address);
        if (code !== "0x") {
          record.runtimeCodeHash = keccak256(code);
          manifest.contracts[name] = record.address;
          save();
          return;
        }
        if (record.deployNonce !== undefined) {
          const pendingNonce = await ethersLib.provider.getTransactionCount(manifest.deployer!, "pending");
          if (pendingNonce > record.deployNonce) {
            throw new Error(
              `${name} pre-broadcast intent at ${record.address} (nonce ${record.deployNonce}) is pending or used ` +
                "on-chain without deployed code; reconcile before retrying."
            );
          }
        }
        throw new Error(
          `${name} pre-broadcast intent at ${record.address} has no transaction hash and no on-chain code; ` +
            "inspect deployer nonce before retrying."
        );
      }
      const receipt = await ethersLib.provider.getTransactionReceipt(record.deployTxHash);
      const code = receipt ? await ethersLib.provider.getCode(record.address) : "0x";
      if (
        !receipt ||
        receipt.status !== 1 ||
        receipt.contractAddress?.toLowerCase() !== record.address.toLowerCase() ||
        code === "0x"
      ) {
        throw new Error(
          `${name} deployment ${record.deployTxHash} is recorded but not confirmed with code at ${record.address}; ` +
            "retry once mined without redeploying."
        );
      }
      record.blockNumber = receipt.blockNumber;
      record.runtimeCodeHash = keccak256(code);
      manifest.contracts[name] = record.address;
      save();
    };

    const missing: PilotGovernedContractName[] = [];
    for (const name of PILOT_GOVERNED_CONTRACTS) {
      const existingRecord = manifest.deploymentRecords?.[name];
      const existingAddr = manifest.contracts[name];
      if (existingRecord) {
        if (!existingRecord.runtimeCodeHash) {
          await finalize(name, existingRecord);
        } else {
          const liveHash = keccak256(await ethersLib.provider.getCode(existingRecord.address));
          if (liveHash !== existingRecord.runtimeCodeHash) {
            throw new Error(`${name} runtime code hash at ${existingRecord.address} differs from manifest`);
          }
          manifest.contracts[name] = existingRecord.address;
        }
      } else if (existingAddr) {
        const code = await ethersLib.provider.getCode(existingAddr);
        if (code === "0x") {
          throw new Error(`${name} address ${existingAddr} in manifest has no deployed code`);
        }
        manifest.deploymentRecords![name] = { address: existingAddr, runtimeCodeHash: keccak256(code) };
      } else {
        missing.push(name);
      }
    }

    if (missing.length > 0) {
      log("Governed pilot deployment (development-unapproved)");
      log(`  network:   ${options.networkName} (chain ${chainId})`);
      log(`  deployer:  ${deployer.address}`);
      log(`  admin:     ${admin}`);
      log(`  timelock:  ${minTimelockSeconds}s`);
      log(`  contracts: ${missing.join(", ")}`);
      if (!options.skipConfirm) {
        if (!options.confirm) {
          throw new Error(
            "Aborted: no confirm callback was given and skipConfirm is not set; no transaction was sent."
          );
        }
        if ((await options.confirm('Type "deploy" to send these deployment transactions: ')).trim() !== "deploy") {
          throw new Error("Aborted: deployment was not confirmed; no transaction was sent.");
        }
      }

      for (const name of missing) {
        lock.assertHeld();
        const ctorArgs: unknown[] =
          name === "PilotVerifierRouter"
            ? [admin, minTimelockSeconds]
            : name === "PilotQuorumCheckpoint"
              ? [admin]
              : [admin, manifest.contracts.PilotVerifierRouter, manifest.contracts.PilotQuorumCheckpoint];
        const deployNonce = await ethersLib.provider.getTransactionCount(deployer.address, "pending");
        const predictedAddress = getCreateAddress({ from: deployer.address, nonce: deployNonce });
        const record: GovernedContractRecord = { address: predictedAddress, deployNonce };
        // Persist deterministic pre-broadcast intent atomically BEFORE sending the transaction.
        manifest.deploymentRecords![name] = record;
        manifest.contracts[name] = predictedAddress;
        manifest.status = "in-progress";
        save();
        const Factory = await ethersLib.getContractFactory(name, deployer);
        const contract = await Factory.deploy(...ctorArgs, { nonce: deployNonce });
        record.address = await contract.getAddress();
        record.deployTxHash = contract.deploymentTransaction()!.hash;
        manifest.contracts[name] = record.address;
        save();
        await contract.waitForDeployment();
        await finalize(name, record);
      }
    }

    manifest.status = "complete";
    save();
    return manifest;
  });
}
