import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, test, vi } from 'vitest';
import {
  PILOT_GOVERNED_CONTRACTS,
  PILOT_GOVERNED_MANIFEST_SCHEMA,
  deployPilotGoverned,
} from '../../packages/contracts/scripts/deploy-pilot-governed';

function makeMockEthers(chainId: bigint, deployerAddress = '0x1111111111111111111111111111111111111111') {
  const deployedAddresses: Record<string, string> = {
    PilotVerifierRouter: '0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    PilotQuorumCheckpoint: '0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
    PilotGovernedRegistry: '0xcccccccccccccccccccccccccccccccccccccccc',
  };
  const deployCalls: Array<{ name: string; args: unknown[] }> = [];
  const codeByAddr = new Map<string, string>();
  const receipts = new Map<string, unknown>();
  let nonce = 0;
  const deployer = { address: deployerAddress };
  const ethersLib = {
    provider: {
      getNetwork: vi.fn(async () => ({ chainId })),
      getTransactionCount: vi.fn(async () => nonce),
      getCode: vi.fn(async (addr: string) => codeByAddr.get(addr.toLowerCase()) ?? '0x'),
      getTransactionReceipt: vi.fn(async (hash: string) => receipts.get(hash) ?? null),
    },
    getSigners: vi.fn(async () => [deployer]),
    getContractFactory: vi.fn(async (name: string) => ({
      deploy: vi.fn(async (...args: unknown[]) => {
        const txNum = ++nonce;
        const txHash = '0x' + txNum.toString(16).padStart(64, '0');
        const target = deployedAddresses[name];
        deployCalls.push({ name, args });
        return {
          deploymentTransaction: () => ({ hash: txHash }),
          waitForDeployment: vi.fn(async () => {
            codeByAddr.set(target.toLowerCase(), '0x60' + txNum.toString(16).padStart(2, '0'));
            receipts.set(txHash, { status: 1, contractAddress: target, blockNumber: txNum });
          }),
          getAddress: vi.fn(async () => target),
        };
      }),
    })),
  };
  return {
    ethersLib: ethersLib as unknown as Parameters<typeof deployPilotGoverned>[0],
    deployCalls,
    deployedAddresses,
    codeByAddr,
    receipts,
  };
}

const ADMIN = '0x2222222222222222222222222222222222222222';

describe('deployPilotGoverned contract script', () => {
  test('exports governed schema and contract names', () => {
    expect(PILOT_GOVERNED_MANIFEST_SCHEMA).toBe('clearproof-pilot-governed-deployment-v1');
    expect(PILOT_GOVERNED_CONTRACTS).toEqual([
      'PilotVerifierRouter',
      'PilotQuorumCheckpoint',
      'PilotGovernedRegistry',
    ]);
  });

  test('uses the pilot network allowlist and checks the RPC chain ID before any deployment', async () => {
    const { ethersLib: ethMainnet, deployCalls: mainnetCalls } = makeMockEthers(1n);
    await expect(
      deployPilotGoverned(ethMainnet, { networkName: 'sepolia', admin: ADMIN, skipConfirm: true }),
    ).rejects.toThrow('network "sepolia" must be chain 11155111, but the RPC reports chain 1');
    expect(mainnetCalls).toEqual([]);

    // A name that is neither local nor a testnet entry is refused without contacting the RPC,
    // even if it does not contain "mainnet" (the old blocklist let these through).
    for (const name of ['Arbitrum-Mainnet', 'ethereum', 'polygon', 'unknown-net']) {
      const { ethersLib, deployCalls } = makeMockEthers(31337n);
      await expect(
        deployPilotGoverned(ethersLib, { networkName: name, admin: ADMIN, skipConfirm: true }),
      ).rejects.toThrow('only the local Hardhat networks and networks marked testnet: true');
      expect(ethersLib.provider.getNetwork).not.toHaveBeenCalled();
      expect(deployCalls).toEqual([]);
    }

    // A local name on a non-local chain is refused too.
    const { ethersLib: localOnSepolia } = makeMockEthers(11155111n);
    await expect(
      deployPilotGoverned(localOnSepolia, { networkName: 'hardhat', skipConfirm: true }),
    ).rejects.toThrow('must be chain 31337');
  });

  test('requires an explicit nonzero admin off the local networks', async () => {
    const { ethersLib, deployCalls } = makeMockEthers(11155111n);
    await expect(deployPilotGoverned(ethersLib, { networkName: 'sepolia', skipConfirm: true })).rejects.toThrow(
      'An explicit admin address is required for "sepolia"',
    );
    await expect(
      deployPilotGoverned(ethersLib, { networkName: 'sepolia', admin: '', skipConfirm: true }),
    ).rejects.toThrow('An explicit admin address is required');
    await expect(
      deployPilotGoverned(ethersLib, {
        networkName: 'sepolia',
        admin: '0x0000000000000000000000000000000000000000',
        skipConfirm: true,
      }),
    ).rejects.toThrow('admin must be a nonzero address');
    await expect(
      deployPilotGoverned(ethersLib, { networkName: 'sepolia', admin: 'not-an-address', skipConfirm: true }),
    ).rejects.toThrow('admin must be a nonzero address');
    expect(deployCalls).toEqual([]);
  });

  test('refuses when no deployer account is configured', async () => {
    const { ethersLib } = makeMockEthers(31337n);
    (ethersLib.getSigners as unknown as ReturnType<typeof vi.fn>).mockResolvedValueOnce([]);
    await expect(deployPilotGoverned(ethersLib, { networkName: 'hardhat', skipConfirm: true })).rejects.toThrow(
      'No deployer account is configured for "hardhat"',
    );
  });

  test('requires a typed "deploy" confirmation unless skipConfirm is set', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clearproof-gov-confirm-'));
    const outPath = path.join(tmpDir, 'sepolia-governed.json');
    try {
      const { ethersLib, deployCalls } = makeMockEthers(11155111n);
      await expect(
        deployPilotGoverned(ethersLib, { networkName: 'sepolia', admin: ADMIN, manifestOutPath: outPath }),
      ).rejects.toThrow('no confirm callback was given');
      const lines: string[] = [];
      const confirm = vi.fn(async () => 'yes');
      await expect(
        deployPilotGoverned(ethersLib, {
          networkName: 'sepolia',
          admin: ADMIN,
          manifestOutPath: outPath,
          confirm,
          log: (l) => lines.push(l),
        }),
      ).rejects.toThrow('Aborted: deployment was not confirmed; no transaction was sent.');
      expect(confirm).toHaveBeenCalledTimes(1);
      expect(deployCalls).toEqual([]);
      expect(lines.join('\n')).toContain('sepolia (chain 11155111)');
      expect(lines.join('\n')).toContain(`admin:     ${ADMIN}`);

      const manifest = await deployPilotGoverned(ethersLib, {
        networkName: 'sepolia',
        admin: ADMIN,
        manifestOutPath: outPath,
        confirm: async () => ' deploy\n',
      });
      expect(manifest.admin).toBe(ADMIN);
      expect(deployCalls).toHaveLength(3);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test('refuses non-positive or non-integer timelock values', async () => {
    const { ethersLib } = makeMockEthers(11155111n);
    await expect(
      deployPilotGoverned(ethersLib, { networkName: 'sepolia', admin: ADMIN, minTimelockSeconds: 0, skipConfirm: true }),
    ).rejects.toThrow('minTimelockSeconds must be a positive integer');
    await expect(
      deployPilotGoverned(ethersLib, { networkName: 'sepolia', admin: ADMIN, minTimelockSeconds: 1.5, skipConfirm: true }),
    ).rejects.toThrow('minTimelockSeconds must be a positive integer');
  });

  test('defaults the admin to the deployer only on local networks', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clearproof-gov-local-'));
    const outPath = path.join(tmpDir, 'hardhat-governed.json');
    try {
      const { ethersLib, deployCalls, deployedAddresses } = makeMockEthers(31337n);
      const manifest = await deployPilotGoverned(ethersLib, {
        networkName: 'hardhat',
        manifestOutPath: outPath,
        skipConfirm: true,
      });

      expect(manifest).toMatchObject({
        schema: PILOT_GOVERNED_MANIFEST_SCHEMA,
        status: 'complete',
        network: 'hardhat',
        chainId: '31337',
        admin: '0x1111111111111111111111111111111111111111',
        deployer: '0x1111111111111111111111111111111111111111',
        minTimelockSeconds: 3600,
        contracts: deployedAddresses,
      });
      expect(deployCalls).toEqual([
        { name: 'PilotVerifierRouter', args: ['0x1111111111111111111111111111111111111111', 3600, { nonce: 0 }] },
        { name: 'PilotQuorumCheckpoint', args: ['0x1111111111111111111111111111111111111111', { nonce: 1 }] },
        {
          name: 'PilotGovernedRegistry',
          args: [
            '0x1111111111111111111111111111111111111111',
            deployedAddresses.PilotVerifierRouter,
            deployedAddresses.PilotQuorumCheckpoint,
            { nonce: 2 },
          ],
        },
      ]);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test('honors explicit admin, custom timelock, and writes manifestOutPath', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clearproof-gov-test-'));
    const outPath = path.join(tmpDir, 'nested', 'sepolia-governed.json');
    try {
      const explicitAdmin = '0x2222222222222222222222222222222222222222';
      const { ethersLib, deployCalls, deployedAddresses } = makeMockEthers(11155111n);
      const manifest = await deployPilotGoverned(ethersLib, {
        networkName: 'sepolia',
        admin: explicitAdmin,
        minTimelockSeconds: 7200,
        manifestOutPath: outPath,
        skipConfirm: true,
      });

      expect(manifest.admin).toBe(explicitAdmin);
      expect(manifest.minTimelockSeconds).toBe(7200);
      expect(deployCalls[0].args).toEqual([explicitAdmin, 7200, { nonce: 0 }]);
      const written = JSON.parse(fs.readFileSync(outPath, 'utf8'));
      expect(written).toMatchObject({
        schema: PILOT_GOVERNED_MANIFEST_SCHEMA,
        status: 'complete',
        network: 'sepolia',
        chainId: '11155111',
        admin: explicitAdmin,
        minTimelockSeconds: 7200,
        contracts: deployedAddresses,
      });
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  test('requires manifestOutPath and handles resume, verification, legacy manifests, and pre-broadcast reconciliation', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clearproof-gov-resume-'));
    const outPath = path.join(tmpDir, 'governed.json');
    try {
      const { ethersLib, deployCalls, deployedAddresses, codeByAddr, receipts } = makeMockEthers(31337n);

      // Missing/blank manifestOutPath rejected
      await expect(
        deployPilotGoverned(ethersLib, { networkName: 'hardhat', manifestOutPath: '   ', skipConfirm: true }),
      ).rejects.toThrow(/manifestOutPath is required/);

      // Initial deploy succeeds
      const first = await deployPilotGoverned(ethersLib, {
        networkName: 'hardhat',
        manifestOutPath: outPath,
        skipConfirm: true,
      });
      expect(deployCalls).toHaveLength(3);

      // Complete manifest verifies with zero extra deployments
      const second = await deployPilotGoverned(ethersLib, {
        networkName: 'hardhat',
        manifestOutPath: outPath,
        confirm: async () => {
          throw new Error('must not prompt');
        },
      });
      expect(second.contracts).toEqual(first.contracts);
      expect(deployCalls).toHaveLength(3);

      // Parameter & deployer mismatches rejected
      const saved = JSON.parse(fs.readFileSync(outPath, 'utf8'));
      for (const patch of [
        { schema: 'wrong' },
        { network: 'localhost' },
        { chainId: '1' },
        { admin: ADMIN },
        { minTimelockSeconds: 999 },
      ]) {
        fs.writeFileSync(outPath, JSON.stringify({ ...saved, ...patch }));
        await expect(
          deployPilotGoverned(ethersLib, { networkName: 'hardhat', manifestOutPath: outPath, skipConfirm: true }),
        ).rejects.toThrow(/does not match target parameters/);
      }
      fs.writeFileSync(outPath, JSON.stringify({ ...saved, deployer: ADMIN }));
      await expect(
        deployPilotGoverned(ethersLib, { networkName: 'hardhat', manifestOutPath: outPath, skipConfirm: true }),
      ).rejects.toThrow(/was started by/);

      // Runtime code hash drift on an already-confirmed record fails closed
      fs.writeFileSync(outPath, JSON.stringify(saved));
      const regAddr = deployedAddresses.PilotGovernedRegistry.toLowerCase();
      const origRegCode = codeByAddr.get(regAddr)!;
      codeByAddr.set(regAddr, '0x60ff');
      await expect(
        deployPilotGoverned(ethersLib, { networkName: 'hardhat', manifestOutPath: outPath, skipConfirm: true }),
      ).rejects.toThrow(/runtime code hash .* differs from manifest/);
      codeByAddr.set(regAddr, origRegCode);

      // Legacy manifest without deployer/deploymentRecords adopts existing on-chain code or rejects missing code
      const legacy = {
        schema: PILOT_GOVERNED_MANIFEST_SCHEMA,
        status: 'complete',
        network: 'hardhat',
        chainId: '31337',
        admin: saved.admin,
        minTimelockSeconds: 3600,
        contracts: saved.contracts,
      };
      fs.writeFileSync(outPath, JSON.stringify(legacy));
      const adopted = await deployPilotGoverned(ethersLib, {
        networkName: 'hardhat',
        manifestOutPath: outPath,
        skipConfirm: true,
      });
      expect(adopted.deploymentRecords?.PilotGovernedRegistry?.runtimeCodeHash).toBeTruthy();

      codeByAddr.delete(regAddr);
      fs.writeFileSync(outPath, JSON.stringify(legacy));
      await expect(
        deployPilotGoverned(ethersLib, { networkName: 'hardhat', manifestOutPath: outPath, skipConfirm: true }),
      ).rejects.toThrow(/has no deployed code/);
      codeByAddr.set(regAddr, origRegCode);

      // Pre-broadcast intent without deployTxHash: reconciles when code exists, fails when code absent
      const preBroadcast = JSON.parse(JSON.stringify(saved));
      preBroadcast.status = 'in-progress';
      preBroadcast.deploymentRecords.PilotGovernedRegistry = {
        address: deployedAddresses.PilotGovernedRegistry,
        deployNonce: 2,
      };
      fs.writeFileSync(outPath, JSON.stringify(preBroadcast));
      const reconciled = await deployPilotGoverned(ethersLib, {
        networkName: 'hardhat',
        manifestOutPath: outPath,
        skipConfirm: true,
      });
      expect(reconciled.status).toBe('complete');

      codeByAddr.delete(regAddr);
      fs.writeFileSync(outPath, JSON.stringify(preBroadcast));
      await expect(
        deployPilotGoverned(ethersLib, { networkName: 'hardhat', manifestOutPath: outPath, skipConfirm: true }),
      ).rejects.toThrow(/pending or used on-chain/);

      preBroadcast.deploymentRecords.PilotGovernedRegistry = {
        address: deployedAddresses.PilotGovernedRegistry,
        deployNonce: 99,
      };
      fs.writeFileSync(outPath, JSON.stringify(preBroadcast));
      await expect(
        deployPilotGoverned(ethersLib, { networkName: 'hardhat', manifestOutPath: outPath, skipConfirm: true }),
      ).rejects.toThrow(/no transaction hash and no on-chain code/);

      preBroadcast.deploymentRecords.PilotGovernedRegistry = {
        address: deployedAddresses.PilotGovernedRegistry,
      };
      fs.writeFileSync(outPath, JSON.stringify(preBroadcast));
      await expect(
        deployPilotGoverned(ethersLib, { networkName: 'hardhat', manifestOutPath: outPath, skipConfirm: true }),
      ).rejects.toThrow(/no transaction hash and no on-chain code/);

      // Unconfirmed deployTxHash: missing receipt / status 0 / wrong address / no code all fail closed
      const pendingTx = JSON.parse(JSON.stringify(saved));
      const txHash = '0x' + '3'.padStart(64, '0');
      pendingTx.status = 'in-progress';
      pendingTx.deploymentRecords.PilotGovernedRegistry = {
        address: deployedAddresses.PilotGovernedRegistry,
        deployTxHash: txHash,
      };
      fs.writeFileSync(outPath, JSON.stringify(pendingTx));
      receipts.delete(txHash);
      await expect(
        deployPilotGoverned(ethersLib, { networkName: 'hardhat', manifestOutPath: outPath, skipConfirm: true }),
      ).rejects.toThrow(/not confirmed with code/);
      for (const badReceipt of [
        { status: 0, contractAddress: deployedAddresses.PilotGovernedRegistry, blockNumber: 3 },
        { status: 1, contractAddress: ADMIN, blockNumber: 3 },
        { status: 1, contractAddress: deployedAddresses.PilotGovernedRegistry, blockNumber: 3 },
      ]) {
        receipts.set(txHash, badReceipt);
        await expect(
          deployPilotGoverned(ethersLib, { networkName: 'hardhat', manifestOutPath: outPath, skipConfirm: true }),
        ).rejects.toThrow(/not confirmed with code/);
      }
      codeByAddr.set(regAddr, origRegCode);
      const finalized = await deployPilotGoverned(ethersLib, {
        networkName: 'hardhat',
        manifestOutPath: outPath,
        skipConfirm: true,
      });
      expect(finalized.status).toBe('complete');
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
