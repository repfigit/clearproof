import { expect } from "chai";
import { ethers } from "hardhat";
import { time } from "@nomicfoundation/hardhat-network-helpers";

describe("PilotVerifierRouter (8-signal pilot-transfer-v3)", () => {
  const SELECTOR_BN254 = ethers.keccak256(ethers.toUtf8Bytes("pilot-transfer-v3-bn254"));
  const SELECTOR_BLS = ethers.keccak256(ethers.toUtf8Bytes("pilot-transfer-v3-bls12381"));
  const MANIFEST_A = ethers.keccak256(ethers.toUtf8Bytes("manifest-a"));
  const MANIFEST_B = ethers.keccak256(ethers.toUtf8Bytes("manifest-b"));
  const TIMELOCK = 3600;
  const PROOF_A: [bigint, bigint] = [1n, 2n];
  const PROOF_B: [[bigint, bigint], [bigint, bigint]] = [
    [3n, 4n],
    [5n, 6n],
  ];
  const PROOF_C: [bigint, bigint] = [7n, 8n];

  function signalsWithEvaluatedAt(evaluatedAt: number): [bigint, bigint, bigint, bigint, bigint, bigint, bigint, bigint] {
    return [10n, 20n, 30n, 40n, BigInt(evaluatedAt), BigInt(evaluatedAt + 300), 31337n, 1n];
  }

  async function deployFixture() {
    const [admin, pauser, emergency, other] = await ethers.getSigners();
    const Router = await ethers.getContractFactory("PilotVerifierRouter");
    const router = await Router.deploy(admin.address, TIMELOCK);
    const Mock = await ethers.getContractFactory("MockPilotVerifier");
    const verifierA = await Mock.deploy(MANIFEST_A);
    const verifierB = await Mock.deploy(MANIFEST_B);
    const zeroManifestVerifier = await Mock.deploy(ethers.ZeroHash);
    await router.grantRole(await router.PAUSER_ROLE(), pauser.address);
    await router.grantRole(await router.EMERGENCY_ROLE(), emergency.address);
    return { router, verifierA, verifierB, zeroManifestVerifier, admin, pauser, emergency, other };
  }

  it("rejects zero timelock at deployment", async () => {
    const [admin] = await ethers.getSigners();
    const Router = await ethers.getContractFactory("PilotVerifierRouter");
    await expect(Router.deploy(admin.address, 0)).to.be.revertedWithCustomError(Router, "InvalidDelay");
  });

  it("registers, timelocks, activates, verifies, and rejects invalid inputs", async () => {
    const { router, verifierA, verifierB, zeroManifestVerifier, admin, other } = await deployFixture();

    await expect(router.registerVerifier(ethers.ZeroHash, await verifierA.getAddress(), "bad")).to.be.revertedWithCustomError(
      router,
      "InvalidSelector"
    );
    await expect(router.registerVerifier(SELECTOR_BN254, ethers.ZeroAddress, "bad")).to.be.revertedWithCustomError(
      router,
      "InvalidVerifier"
    );
    await expect(router.registerVerifier(SELECTOR_BN254, other.address, "eoa")).to.be.revertedWithCustomError(
      router,
      "InvalidVerifier"
    );
    await expect(
      router.registerVerifier(SELECTOR_BN254, await zeroManifestVerifier.getAddress(), "zero-manifest")
    ).to.be.revertedWithCustomError(router, "InvalidVerifier");

    // Absent verifier checks
    expect(await router.isVerifierResolvable(SELECTOR_BN254)).to.equal(false);
    expect(await router.getVerifier(SELECTOR_BN254)).to.equal(ethers.ZeroAddress);
    await expect(router.activateVerifier(SELECTOR_BN254)).to.be.revertedWithCustomError(router, "VerifierNotFound");
    await expect(
      router.verifyProof(SELECTOR_BN254, PROOF_A, PROOF_B, PROOF_C, signalsWithEvaluatedAt(100))
    ).to.be.revertedWithCustomError(router, "VerifierNotFound");

    // Schedule and reject duplicate pending selector
    await expect(router.registerVerifier(SELECTOR_BN254, await verifierA.getAddress(), "bn254-v3")).to.emit(
      router,
      "VerifierScheduled"
    );
    await expect(
      router.registerVerifier(SELECTOR_BN254, await verifierB.getAddress(), "dup-pending")
    ).to.be.revertedWithCustomError(router, "SelectorReserved");

    // Cannot activate before timelock
    await expect(router.activateVerifier(SELECTOR_BN254)).to.be.revertedWithCustomError(router, "TimelockActive");

    await time.increase(TIMELOCK);
    await expect(router.activateVerifier(SELECTOR_BN254)).to.emit(router, "VerifierActivated");
    expect(await router.getVerifier(SELECTOR_BN254)).to.equal(await verifierA.getAddress());
    expect(await router.isVerifierResolvable(SELECTOR_BN254)).to.equal(true);

    // Cannot re-register an active selector
    await expect(
      router.registerVerifier(SELECTOR_BN254, await verifierB.getAddress(), "dup-active")
    ).to.be.revertedWithCustomError(router, "SelectorReserved");

    // Verify proof delegates to underlying verifier (both BN254 and curve-agnostic bytes paths)
    const now = await time.latest();
    expect(await router.verifyProof(SELECTOR_BN254, PROOF_A, PROOF_B, PROOF_C, signalsWithEvaluatedAt(now))).to.equal(true);
    expect(await router.verifyProofBytes(SELECTOR_BN254, "0x1234", signalsWithEvaluatedAt(now))).to.equal(true);
    await verifierA.setResult(false);
    expect(await router.verifyProof(SELECTOR_BN254, PROOF_A, PROOF_B, PROOF_C, signalsWithEvaluatedAt(now))).to.equal(false);
    expect(await router.verifyProofBytes(SELECTOR_BN254, "0x1234", signalsWithEvaluatedAt(now))).to.equal(false);

    // Codehash tamper detection during activation and verification
    await router.registerVerifier(SELECTOR_BLS, await verifierB.getAddress(), "bls-v3");
    await time.increase(TIMELOCK);
    await ethers.provider.send("hardhat_setCode", [await verifierB.getAddress(), "0x60016000526001601ff3"]);
    await expect(router.activateVerifier(SELECTOR_BLS)).to.be.revertedWithCustomError(router, "VerifierCodeChanged");

    await ethers.provider.send("hardhat_setCode", [await verifierA.getAddress(), "0x60016000526001601ff3"]);
    await expect(
      router.verifyProof(SELECTOR_BN254, PROOF_A, PROOF_B, PROOF_C, signalsWithEvaluatedAt(now))
    ).to.be.revertedWithCustomError(router, "VerifierCodeChanged");
    expect(admin.address).to.be.a("string");
  });

  it("enforces timelocked retirement grace, emergency disable, and pause controls", async () => {
    const { router, verifierA, verifierB, pauser, emergency } = await deployFixture();

    // Retirement/disable error paths on absent verifier
    await expect(router.scheduleRetirement(SELECTOR_BN254)).to.be.revertedWithCustomError(router, "VerifierNotFound");
    await expect(router.completeRetirement(SELECTOR_BN254)).to.be.revertedWithCustomError(router, "VerifierNotFound");
    await expect(router.connect(emergency).disableVerifier(SELECTOR_BN254)).to.be.revertedWithCustomError(
      router,
      "VerifierNotFound"
    );

    // Activate verifierA & verifierB
    await router.registerVerifier(SELECTOR_BN254, await verifierA.getAddress(), "bn254-v3");
    await router.registerVerifier(SELECTOR_BLS, await verifierB.getAddress(), "bls-v3");
    await time.increase(TIMELOCK);
    await router.activateVerifier(SELECTOR_BN254);
    await router.activateVerifier(SELECTOR_BLS);

    // Schedule retirement + reject duplicate + reject premature completion
    await expect(router.scheduleRetirement(SELECTOR_BN254)).to.emit(router, "VerifierRetirementScheduled");
    await expect(router.scheduleRetirement(SELECTOR_BN254)).to.be.revertedWithCustomError(
      router,
      "VerifierAlreadyRetiring"
    );
    await expect(router.completeRetirement(SELECTOR_BN254)).to.be.revertedWithCustomError(router, "TimelockActive");

    // Complete retirement -> enters 1-day grace period
    await time.increase(TIMELOCK);
    await expect(router.completeRetirement(SELECTOR_BN254)).to.emit(router, "VerifierRetired");
    const retiredAt = await time.latest();
    expect(await router.isVerifierResolvable(SELECTOR_BN254)).to.equal(true);

    // Cannot schedule retirement on already-retired verifier
    await expect(router.scheduleRetirement(SELECTOR_BN254)).to.be.revertedWithCustomError(router, "VerifierNotActive");

    // In-flight proof (evaluated_at <= retiredAt) succeeds during grace; new proof (evaluated_at > retiredAt) reverts
    expect(await router.verifyProof(SELECTOR_BN254, PROOF_A, PROOF_B, PROOF_C, signalsWithEvaluatedAt(retiredAt))).to.equal(
      true
    );
    await expect(
      router.verifyProof(SELECTOR_BN254, PROOF_A, PROOF_B, PROOF_C, signalsWithEvaluatedAt(retiredAt + 1))
    ).to.be.revertedWithCustomError(router, "VerifierDisabledError");

    // After grace expires, resolvable becomes false and verification reverts
    await time.increase(86401);
    expect(await router.isVerifierResolvable(SELECTOR_BN254)).to.equal(false);
    await expect(
      router.verifyProof(SELECTOR_BN254, PROOF_A, PROOF_B, PROOF_C, signalsWithEvaluatedAt(retiredAt))
    ).to.be.revertedWithCustomError(router, "VerifierDisabledError");

    // Emergency disable on verifierB + cannot complete retirement after emergency disable + cannot double disable
    await router.scheduleRetirement(SELECTOR_BLS);
    await time.increase(TIMELOCK);
    await expect(router.connect(emergency).disableVerifier(SELECTOR_BLS)).to.emit(router, "VerifierDisabled");
    expect(await router.isVerifierResolvable(SELECTOR_BLS)).to.equal(false);
    await expect(router.connect(emergency).disableVerifier(SELECTOR_BLS)).to.be.revertedWithCustomError(
      router,
      "VerifierDisabledError"
    );
    await expect(router.completeRetirement(SELECTOR_BLS)).to.be.revertedWithCustomError(router, "VerifierDisabledError");

    // Pause / unpause + unauthorized role checks
    await expect(router.connect(emergency).pause()).to.be.revertedWithCustomError(router, "AccessControlUnauthorizedAccount");
    await router.connect(pauser).pause();
    await expect(router.connect(pauser).unpause()).to.be.revertedWithCustomError(router, "AccessControlUnauthorizedAccount");
    await expect(
      router.verifyProof(SELECTOR_BN254, PROOF_A, PROOF_B, PROOF_C, signalsWithEvaluatedAt(retiredAt))
    ).to.be.revertedWithCustomError(router, "EnforcedPause");
    await expect(
      router.verifyProofBytes(SELECTOR_BN254, "0x1234", signalsWithEvaluatedAt(retiredAt))
    ).to.be.revertedWithCustomError(router, "EnforcedPause");
    await router.unpause();

    await expect(
      router.connect(pauser).registerVerifier(SELECTOR_BN254, await verifierA.getAddress(), "unauth")
    ).to.be.revertedWithCustomError(router, "AccessControlUnauthorizedAccount");
    await expect(router.connect(pauser).activateVerifier(SELECTOR_BN254)).to.be.revertedWithCustomError(
      router,
      "AccessControlUnauthorizedAccount"
    );
    await expect(router.connect(pauser).scheduleRetirement(SELECTOR_BN254)).to.be.revertedWithCustomError(
      router,
      "AccessControlUnauthorizedAccount"
    );
    await expect(router.connect(pauser).completeRetirement(SELECTOR_BN254)).to.be.revertedWithCustomError(
      router,
      "AccessControlUnauthorizedAccount"
    );
    await expect(router.connect(pauser).disableVerifier(SELECTOR_BN254)).to.be.revertedWithCustomError(
      router,
      "AccessControlUnauthorizedAccount"
    );
  });
});
