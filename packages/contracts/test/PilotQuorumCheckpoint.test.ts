import { expect } from "chai";
import { ethers } from "hardhat";
import { time } from "@nomicfoundation/hardhat-network-helpers";

describe("PilotQuorumCheckpoint (N-of-M on-chain root quorum & disagreement halt)", () => {
  const TENANT = ethers.keccak256(ethers.toUtf8Bytes("tenant-a"));
  const SCOPE = ethers.keccak256(ethers.toUtf8Bytes("sanctions-root"));
  const DIGEST_1 = ethers.keccak256(ethers.toUtf8Bytes("snap-1"));
  const DIGEST_2 = ethers.keccak256(ethers.toUtf8Bytes("snap-2"));
  const DIGEST_CONFLICT = ethers.keccak256(ethers.toUtf8Bytes("snap-conflict"));
  const SCALAR_FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
  const MAX_SAFE = 9007199254740991n;

  function inp(
    tenantHash: string,
    rootScope: string,
    snapshotDigest: string,
    root: bigint,
    expectedRevision: number | bigint,
    approvalRevision: number | bigint,
    validFrom: number | bigint,
    validUntil: number | bigint
  ) {
    return {
      tenantHash,
      rootScope,
      snapshotDigest,
      root,
      expectedRevision,
      approvalRevision,
      validFrom,
      validUntil,
    };
  }

  async function deployFixture() {
    const [admin, pauser, op1, op2, op3, outsider] = await ethers.getSigners();
    const Factory = await ethers.getContractFactory("PilotQuorumCheckpoint");
    const contract = await Factory.deploy(admin.address);
    await contract.grantRole(await contract.PAUSER_ROLE(), pauser.address);
    return { contract, admin, pauser, op1, op2, op3, outsider };
  }

  it("validates quorum configuration and enforces 2-of-3 publication + disagreement halt", async () => {
    const { contract, pauser, op1, op2, op3, outsider } = await deployFixture();

    await expect(contract.configureQuorum(ethers.ZeroHash, [op1.address], 1)).to.be.revertedWithCustomError(
      contract,
      "InvalidScope"
    );
    await expect(contract.configureQuorum(TENANT, [], 1)).to.be.revertedWithCustomError(contract, "InvalidQuorumConfig");
    await expect(contract.configureQuorum(TENANT, [op1.address], 0)).to.be.revertedWithCustomError(
      contract,
      "InvalidQuorumConfig"
    );
    await expect(contract.configureQuorum(TENANT, [op1.address], 2)).to.be.revertedWithCustomError(
      contract,
      "InvalidQuorumConfig"
    );
    const tooMany = Array.from({ length: 17 }, () => ethers.Wallet.createRandom().address);
    await expect(contract.configureQuorum(TENANT, tooMany, 1)).to.be.revertedWithCustomError(
      contract,
      "InvalidQuorumConfig"
    );
    await expect(contract.configureQuorum(TENANT, [ethers.ZeroAddress], 1)).to.be.revertedWithCustomError(
      contract,
      "InvalidQuorumConfig"
    );
    await expect(contract.configureQuorum(TENANT, [op1.address, op1.address], 1)).to.be.revertedWithCustomError(
      contract,
      "InvalidQuorumConfig"
    );
    await expect(contract.clearHalt(ethers.ZeroHash)).to.be.revertedWithCustomError(contract, "InvalidScope");

    await expect(contract.configureQuorum(TENANT, [op1.address, op2.address, op3.address], 2)).to.emit(
      contract,
      "QuorumConfigured"
    );
    expect(await contract.isCurrent(TENANT, SCOPE)).to.equal(false);

    const now = await time.latest();
    const validFrom = now - 10;
    const validUntil = now + 3600;

    await expect(
      contract.connect(op1).attest(inp(ethers.ZeroHash, SCOPE, DIGEST_1, 100n, 0, 1, validFrom, validUntil))
    ).to.be.revertedWithCustomError(contract, "InvalidScope");
    await expect(
      contract.connect(op1).attest(inp(TENANT, ethers.ZeroHash, DIGEST_1, 100n, 0, 1, validFrom, validUntil))
    ).to.be.revertedWithCustomError(contract, "InvalidScope");
    await expect(
      contract.connect(outsider).attest(inp(TENANT, SCOPE, DIGEST_1, 100n, 0, 1, validFrom, validUntil))
    ).to.be.revertedWithCustomError(contract, "UnauthorizedOperator");
    await expect(
      contract.connect(op1).attest(inp(TENANT, SCOPE, DIGEST_1, 100n, 1, 1, validFrom, validUntil))
    ).to.be.revertedWithCustomError(contract, "StaleRevision");
    await expect(
      contract.connect(op1).attest(inp(TENANT, SCOPE, DIGEST_1, 100n, 0, 0, validFrom, validUntil))
    ).to.be.revertedWithCustomError(contract, "StaleRevision");
    await expect(
      contract.connect(op1).attest(inp(TENANT, SCOPE, ethers.ZeroHash, 100n, 0, 1, validFrom, validUntil))
    ).to.be.revertedWithCustomError(contract, "InvalidApproval");
    await expect(
      contract.connect(op1).attest(inp(TENANT, SCOPE, DIGEST_1, SCALAR_FIELD, 0, 1, validFrom, validUntil))
    ).to.be.revertedWithCustomError(contract, "InvalidApproval");
    await expect(
      contract.connect(op1).attest(inp(TENANT, SCOPE, DIGEST_1, 100n, 0, MAX_SAFE + 1n, validFrom, validUntil))
    ).to.be.revertedWithCustomError(contract, "InvalidApproval");
    await expect(
      contract.connect(op1).attest(inp(TENANT, SCOPE, DIGEST_1, 100n, 0, 1, now + 500, now + 1000))
    ).to.be.revertedWithCustomError(contract, "InvalidApproval");
    await expect(
      contract.connect(op1).attest(inp(TENANT, SCOPE, DIGEST_1, 100n, 0, 1, validFrom, now - 1))
    ).to.be.revertedWithCustomError(contract, "InvalidApproval");
    await expect(
      contract.connect(op1).attest(inp(TENANT, SCOPE, DIGEST_1, 100n, 0, 1, validFrom, validFrom + 86401))
    ).to.be.revertedWithCustomError(contract, "InvalidApproval");
    await expect(
      contract.connect(op1).attest(inp(TENANT, SCOPE, DIGEST_1, 100n, 0, 1, validFrom, MAX_SAFE + 1n))
    ).to.be.revertedWithCustomError(contract, "InvalidApproval");

    // 1 of 2 -> OperatorAttested
    await expect(
      contract.connect(op1).attest(inp(TENANT, SCOPE, DIGEST_1, 100n, 0, 1, validFrom, validUntil))
    ).to.emit(contract, "OperatorAttested");
    expect(await contract.isCurrent(TENANT, SCOPE)).to.equal(false);

    // Double attest rejected
    await expect(
      contract.connect(op1).attest(inp(TENANT, SCOPE, DIGEST_1, 100n, 0, 1, validFrom, validUntil))
    ).to.be.revertedWithCustomError(contract, "AlreadyAttested");

    // 2 of 3 -> Published!
    await expect(
      contract.connect(op2).attest(inp(TENANT, SCOPE, DIGEST_1, 100n, 0, 1, validFrom, validUntil))
    ).to.emit(contract, "QuorumCheckpointPublished");
    expect(await contract.isCurrent(TENANT, SCOPE)).to.equal(true);
    const h1 = await contract.head(TENANT, SCOPE);
    expect(h1.revision).to.equal(1n);
    expect(h1.root).to.equal(100n);
    expect(h1.attestationCount).to.equal(2n);

    // validFrom regression rejected
    await expect(
      contract.connect(op1).attest(inp(TENANT, SCOPE, DIGEST_2, 200n, 1, 2, validFrom - 1, validUntil))
    ).to.be.revertedWithCustomError(contract, "InvalidApproval");

    // Disagreement halts tenant
    await contract.connect(op1).attest(inp(TENANT, SCOPE, DIGEST_2, 200n, 1, 2, validFrom, validUntil));
    await expect(
      contract.connect(op2).attest(inp(TENANT, SCOPE, DIGEST_CONFLICT, 999n, 1, 2, validFrom, validUntil))
    ).to.emit(contract, "QuorumDisagreementHalted");
    expect(await contract.halted(TENANT)).to.equal(true);
    expect(await contract.isCurrent(TENANT, SCOPE)).to.equal(false);

    await expect(
      contract.connect(op3).attest(inp(TENANT, SCOPE, DIGEST_2, 200n, 1, 2, validFrom, validUntil))
    ).to.be.revertedWithCustomError(contract, "TenantHalted");

    await expect(contract.clearHalt(TENANT)).to.emit(contract, "HaltCleared");
    await expect(
      contract.connect(op3).attest(inp(TENANT, SCOPE, DIGEST_2, 200n, 1, 2, validFrom + 1, validUntil))
    ).to.emit(contract, "QuorumDisagreementHalted");
    await contract.clearHalt(TENANT);

    // Reconfiguring quorum supersedes prior head epoch
    await contract.configureQuorum(TENANT, [op1.address, op2.address], 2);
    expect(await contract.isCurrent(TENANT, SCOPE)).to.equal(false);

    // Disagreement on validUntil & root-only diff under new epoch
    await contract.connect(op1).attest(inp(TENANT, SCOPE, DIGEST_2, 200n, 1, 2, validFrom, validUntil));
    await expect(
      contract.connect(op2).attest(inp(TENANT, SCOPE, DIGEST_2, 200n, 1, 2, validFrom, validUntil - 1))
    ).to.emit(contract, "QuorumDisagreementHalted");
    await contract.configureQuorum(TENANT, [op1.address, op2.address], 2);
    await contract.connect(op1).attest(inp(TENANT, SCOPE, DIGEST_2, 200n, 1, 2, validFrom, validUntil));
    await expect(
      contract.connect(op2).attest(inp(TENANT, SCOPE, DIGEST_2, 201n, 1, 2, validFrom, validUntil))
    ).to.emit(contract, "QuorumDisagreementHalted");

    // Pause / unpause + unauthorized role checks
    await expect(contract.connect(outsider).configureQuorum(TENANT, [op1.address], 1)).to.be.revertedWithCustomError(
      contract,
      "AccessControlUnauthorizedAccount"
    );
    await expect(contract.connect(outsider).clearHalt(TENANT)).to.be.revertedWithCustomError(
      contract,
      "AccessControlUnauthorizedAccount"
    );
    await expect(contract.connect(outsider).pause()).to.be.revertedWithCustomError(
      contract,
      "AccessControlUnauthorizedAccount"
    );
    await contract.connect(pauser).pause();
    await expect(contract.connect(pauser).unpause()).to.be.revertedWithCustomError(
      contract,
      "AccessControlUnauthorizedAccount"
    );
    await expect(
      contract.connect(op1).attest(inp(TENANT, SCOPE, DIGEST_2, 200n, 1, 2, validFrom, validUntil))
    ).to.be.revertedWithCustomError(contract, "EnforcedPause");
    await contract.unpause();
  });
});
