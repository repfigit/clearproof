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
    await expect(contract.configureQuorum(TENANT, [op1.address, op1.address], 2)).to.be.revertedWithCustomError(
      contract,
      "InvalidQuorumConfig"
    );
    // Thresholds must be a strict majority of the operator set.
    await expect(contract.configureQuorum(TENANT, [op1.address, op2.address], 1)).to.be.revertedWithCustomError(
      contract,
      "InvalidQuorumConfig"
    );
    const four = [op1.address, op2.address, op3.address, outsider.address];
    await expect(contract.configureQuorum(TENANT, four, 2)).to.be.revertedWithCustomError(
      contract,
      "InvalidQuorumConfig"
    );
    const sixteen = Array.from({ length: 16 }, () => ethers.Wallet.createRandom().address);
    await expect(contract.configureQuorum(TENANT, sixteen, 8)).to.be.revertedWithCustomError(
      contract,
      "InvalidQuorumConfig"
    );
    await expect(contract.configureQuorum(TENANT, sixteen, 9)).to.emit(contract, "QuorumConfigured");
    await expect(contract.configureQuorum(TENANT, four, 3)).to.emit(contract, "QuorumConfigured");
    await expect(contract.configureQuorum(TENANT, [op1.address], 1)).to.emit(contract, "QuorumConfigured");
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

  it("halts on a conflicting attestation that arrives after the revision was finalized", async () => {
    const { contract, op1, op2, op3, outsider } = await deployFixture();
    await contract.configureQuorum(TENANT, [op1.address, op2.address, op3.address], 2);
    const now = await time.latest();
    const validFrom = now - 10;
    const validUntil = now + 3600;
    const good = inp(TENANT, SCOPE, DIGEST_1, 100n, 0, 1, validFrom, validUntil);
    await contract.connect(op1).attest(good);
    await expect(contract.connect(op2).attest(good)).to.emit(contract, "QuorumCheckpointPublished");
    const published = await contract.head(TENANT, SCOPE);

    // A matching late attestation is harmless: rejected as stale, head and halt untouched.
    await expect(contract.connect(op3).attest(good)).to.be.revertedWithCustomError(contract, "StaleRevision");
    // An operator that already attested cannot re-attest the finalized revision.
    await expect(
      contract.connect(op1).attest(inp(TENANT, SCOPE, DIGEST_CONFLICT, 999n, 0, 1, validFrom, validUntil))
    ).to.be.revertedWithCustomError(contract, "AlreadyAttested");
    // Non-operators are still refused before any late-attestation handling.
    await expect(
      contract.connect(outsider).attest(inp(TENANT, SCOPE, DIGEST_CONFLICT, 999n, 0, 1, validFrom, validUntil))
    ).to.be.revertedWithCustomError(contract, "UnauthorizedOperator");
    expect(await contract.halted(TENANT)).to.equal(false);
    expect(await contract.head(TENANT, SCOPE)).to.deep.equal(published);

    // Malformed or expired late attestations are rejected without halting the tenant.
    await expect(
      contract.connect(op3).attest(inp(TENANT, SCOPE, DIGEST_CONFLICT, 999n, 1, 1, validFrom, validUntil))
    ).to.be.revertedWithCustomError(contract, "StaleRevision");
    await expect(
      contract.connect(op3).attest(inp(TENANT, SCOPE, ethers.ZeroHash, 999n, 0, 1, validFrom, validUntil))
    ).to.be.revertedWithCustomError(contract, "InvalidApproval");
    await expect(
      contract.connect(op3).attest(inp(TENANT, SCOPE, DIGEST_CONFLICT, SCALAR_FIELD, 0, 1, validFrom, validUntil))
    ).to.be.revertedWithCustomError(contract, "InvalidApproval");
    await expect(
      contract.connect(op3).attest(inp(TENANT, SCOPE, DIGEST_CONFLICT, 999n, 0, 1, validFrom, now - 1))
    ).to.be.revertedWithCustomError(contract, "InvalidApproval");
    await expect(
      contract.connect(op3).attest(inp(TENANT, SCOPE, DIGEST_CONFLICT, 999n, 0, 1, now + 500, now + 1000))
    ).to.be.revertedWithCustomError(contract, "InvalidApproval");
    await expect(
      contract.connect(op3).attest(inp(TENANT, SCOPE, DIGEST_CONFLICT, 999n, 0, 1, validFrom, validFrom + 86401))
    ).to.be.revertedWithCustomError(contract, "InvalidApproval");
    await expect(
      contract.connect(op3).attest(inp(TENANT, SCOPE, DIGEST_CONFLICT, 999n, 0, 1, validFrom, MAX_SAFE + 1n))
    ).to.be.revertedWithCustomError(contract, "InvalidApproval");
    expect(await contract.halted(TENANT)).to.equal(false);

    // A conflicting late attestation from the remaining operator halts the tenant once.
    await expect(
      contract.connect(op3).attest(inp(TENANT, SCOPE, DIGEST_CONFLICT, 999n, 0, 1, validFrom, validUntil))
    )
      .to.emit(contract, "QuorumDisagreementHalted")
      .withArgs(TENANT, SCOPE, 1n, 100n, 999n, op3.address);
    expect(await contract.halted(TENANT)).to.equal(true);
    expect(await contract.isCurrent(TENANT, SCOPE)).to.equal(false);
    expect(await contract.head(TENANT, SCOPE)).to.deep.equal(published);

    // Once admin clears the halt, the same operator cannot replay a conflict for the same revision.
    await contract.clearHalt(TENANT);
    await expect(
      contract.connect(op3).attest(inp(TENANT, SCOPE, DIGEST_1, 100n, 0, 1, validFrom, validUntil - 1))
    ).to.be.revertedWithCustomError(contract, "AlreadyAttested");
    expect(await contract.halted(TENANT)).to.equal(false);

    // Same root with a different validity window or digest on a new revision/epoch is also a conflict.
    const rev2 = inp(TENANT, SCOPE, DIGEST_2, 200n, 1, 2, validFrom, validUntil);
    await contract.connect(op1).attest(rev2);
    await expect(contract.connect(op2).attest(rev2)).to.emit(contract, "QuorumCheckpointPublished");
    await expect(
      contract.connect(op3).attest(inp(TENANT, SCOPE, DIGEST_2, 200n, 1, 2, validFrom, validUntil - 1))
    ).to.emit(contract, "QuorumDisagreementHalted");
    await contract.clearHalt(TENANT);

    const rev3 = inp(TENANT, SCOPE, DIGEST_2, 300n, 2, 3, validFrom, validUntil);
    await contract.connect(op1).attest(rev3);
    await expect(contract.connect(op2).attest(rev3)).to.emit(contract, "QuorumCheckpointPublished");
    await expect(
      contract.connect(op3).attest(inp(TENANT, SCOPE, DIGEST_2, 300n, 2, 3, validFrom + 1, validUntil))
    ).to.emit(contract, "QuorumDisagreementHalted");
    await contract.clearHalt(TENANT);

    // After reconfiguration the finalized head belongs to an older epoch: an attestation for
    // its revision is stale again, not a disagreement.
    await contract.configureQuorum(TENANT, [op1.address, op2.address, op3.address], 2);
    await expect(
      contract.connect(op3).attest(inp(TENANT, SCOPE, DIGEST_CONFLICT, 999n, 2, 3, validFrom, validUntil))
    ).to.be.revertedWithCustomError(contract, "StaleRevision");
    expect(await contract.halted(TENANT)).to.equal(false);
  });

  it("isolates pending votes and late attestations by predecessor expectedRevision (W2-#3)", async () => {
    const { contract, op1, op2, op3 } = await deployFixture();
    await contract.configureQuorum(TENANT, [op1.address, op2.address, op3.address], 2);
    const now = await time.latest();
    const validFrom = now - 10;
    const validUntil = now + 3600;
    const DIGEST_3 = ethers.keccak256(ethers.toUtf8Bytes("snap-3"));

    // Publish revision 1 (predecessor 0)
    const rev1 = inp(TENANT, SCOPE, DIGEST_1, 100n, 0, 1, validFrom, validUntil);
    await contract.connect(op1).attest(rev1);
    await expect(contract.connect(op2).attest(rev1)).to.emit(contract, "QuorumCheckpointPublished");

    // op1 votes early for revision 3 against predecessor revision 1
    await expect(
      contract.connect(op1).attest(inp(TENANT, SCOPE, DIGEST_3, 300n, 1, 3, validFrom, validUntil))
    ).to.emit(contract, "OperatorAttested");

    // op2 & op3 publish revision 2 (predecessor 1)
    const rev2 = inp(TENANT, SCOPE, DIGEST_2, 200n, 1, 2, validFrom, validUntil);
    await contract.connect(op2).attest(rev2);
    await expect(contract.connect(op3).attest(rev2)).to.emit(contract, "QuorumCheckpointPublished");
    expect((await contract.head(TENANT, SCOPE)).revision).to.equal(2n);

    // op2 now votes for revision 3 against predecessor revision 2 — MUST NOT combine with op1's stale predecessor-1 vote!
    await expect(
      contract.connect(op2).attest(inp(TENANT, SCOPE, DIGEST_3, 300n, 2, 3, validFrom, validUntil))
    ).to.emit(contract, "OperatorAttested");
    expect((await contract.head(TENANT, SCOPE)).revision).to.equal(2n);

    // A second fresh vote for predecessor 2 (from op3) finalizes revision 3 cleanly
    await expect(
      contract.connect(op3).attest(inp(TENANT, SCOPE, DIGEST_3, 300n, 2, 3, validFrom, validUntil))
    ).to.emit(contract, "QuorumCheckpointPublished");
    expect((await contract.head(TENANT, SCOPE)).revision).to.equal(3n);

    // Late attestation for revision 3 carrying stale expectedRevision=1 (instead of published predecessor 2) reverts StaleRevision
    await expect(
      contract.connect(op1).attest(inp(TENANT, SCOPE, DIGEST_CONFLICT, 999n, 1, 3, validFrom, validUntil))
    ).to.be.revertedWithCustomError(contract, "StaleRevision");
    expect(await contract.halted(TENANT)).to.equal(false);

    // Late conflicting attestation carrying the matching predecessor expectedRevision=2 still halts the tenant
    await expect(
      contract.connect(op1).attest(inp(TENANT, SCOPE, DIGEST_CONFLICT, 999n, 2, 3, validFrom, validUntil))
    ).to.emit(contract, "QuorumDisagreementHalted");
    expect(await contract.halted(TENANT)).to.equal(true);
  });
});
