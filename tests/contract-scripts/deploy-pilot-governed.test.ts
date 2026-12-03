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
  const deployer = { address: deployerAddress };
  const ethersLib = {
    provider: {
      getNetwork: vi.fn(async () => ({ chainId })),
    },
    getSigners: vi.fn(async () => [deployer]),
    getContractFactory: vi.fn(async (name: string) => ({
      deploy: vi.fn(async (...args: unknown[]) => {
        deployCalls.push({ name, args });
        return {
          waitForDeployment: vi.fn(async () => undefined),
          getAddress: vi.fn(async () => deployedAddresses[name]),
        };
      }),
    })),
  };
  return { ethersLib: ethersLib as unknown as Parameters<typeof deployPilotGoverned>[0], deployCalls, deployedAddresses };
}

describe('deployPilotGoverned contract script', () => {
  test('exports governed schema and contract names', () => {
    expect(PILOT_GOVERNED_MANIFEST_SCHEMA).toBe('clearproof-pilot-governed-deployment-v1');
    expect(PILOT_GOVERNED_CONTRACTS).toEqual([
      'PilotVerifierRouter',
      'PilotQuorumCheckpoint',
      'PilotGovernedRegistry',
    ]);
  });

  test('refuses mainnet chain IDs and mainnet network names', async () => {
    const { ethersLib: ethMainnet } = makeMockEthers(1n);
    await expect(deployPilotGoverned(ethMainnet, { networkName: 'sepolia' })).rejects.toThrow(
      'Refusing governed pilot deployment to mainnet',
    );

    const { ethersLib: namedMainnet } = makeMockEthers(31337n);
    await expect(deployPilotGoverned(namedMainnet, { networkName: 'Arbitrum-Mainnet' })).rejects.toThrow(
      'Refusing governed pilot deployment to mainnet',
    );
  });

  test('refuses non-positive or non-integer timelock values', async () => {
    const { ethersLib } = makeMockEthers(11155111n);
    await expect(
      deployPilotGoverned(ethersLib, { networkName: 'sepolia', minTimelockSeconds: 0 }),
    ).rejects.toThrow('minTimelockSeconds must be a positive integer');
    await expect(
      deployPilotGoverned(ethersLib, { networkName: 'sepolia', minTimelockSeconds: 1.5 }),
    ).rejects.toThrow('minTimelockSeconds must be a positive integer');
  });

  test('deploys router, quorum checkpoint, and governed registry with default admin/timelock', async () => {
    const { ethersLib, deployCalls, deployedAddresses } = makeMockEthers(31337n);
    const manifest = await deployPilotGoverned(ethersLib, { networkName: 'hardhat' });

    expect(manifest).toEqual({
      schema: PILOT_GOVERNED_MANIFEST_SCHEMA,
      network: 'hardhat',
      chainId: '31337',
      admin: '0x1111111111111111111111111111111111111111',
      minTimelockSeconds: 3600,
      contracts: deployedAddresses,
    });
    expect(deployCalls).toEqual([
      { name: 'PilotVerifierRouter', args: ['0x1111111111111111111111111111111111111111', 3600] },
      { name: 'PilotQuorumCheckpoint', args: ['0x1111111111111111111111111111111111111111'] },
      {
        name: 'PilotGovernedRegistry',
        args: [
          '0x1111111111111111111111111111111111111111',
          deployedAddresses.PilotVerifierRouter,
          deployedAddresses.PilotQuorumCheckpoint,
        ],
      },
    ]);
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
      });

      expect(manifest.admin).toBe(explicitAdmin);
      expect(manifest.minTimelockSeconds).toBe(7200);
      expect(deployCalls[0].args).toEqual([explicitAdmin, 7200]);
      const written = JSON.parse(fs.readFileSync(outPath, 'utf8'));
      expect(written).toEqual({
        schema: PILOT_GOVERNED_MANIFEST_SCHEMA,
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
});
