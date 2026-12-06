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
    const { ethersLib, deployCalls } = makeMockEthers(11155111n);
    await expect(deployPilotGoverned(ethersLib, { networkName: 'sepolia', admin: ADMIN })).rejects.toThrow(
      'no confirm callback was given',
    );
    const lines: string[] = [];
    const confirm = vi.fn(async () => 'yes');
    await expect(
      deployPilotGoverned(ethersLib, { networkName: 'sepolia', admin: ADMIN, confirm, log: (l) => lines.push(l) }),
    ).rejects.toThrow('Aborted: deployment was not confirmed; no transaction was sent.');
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(deployCalls).toEqual([]);
    expect(lines.join('\n')).toContain('sepolia (chain 11155111)');
    expect(lines.join('\n')).toContain(`admin:     ${ADMIN}`);

    const manifest = await deployPilotGoverned(ethersLib, {
      networkName: 'sepolia',
      admin: ADMIN,
      confirm: async () => ' deploy\n',
    });
    expect(manifest.admin).toBe(ADMIN);
    expect(deployCalls).toHaveLength(3);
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
    const { ethersLib, deployCalls, deployedAddresses } = makeMockEthers(31337n);
    const manifest = await deployPilotGoverned(ethersLib, { networkName: 'hardhat', skipConfirm: true });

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
        skipConfirm: true,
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
