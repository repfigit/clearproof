import { expect } from "chai";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ethers } from "hardhat";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import { deployPilotGoverned, PILOT_GOVERNED_MANIFEST_SCHEMA } from "../scripts/deploy-pilot-governed";
import { buildValidBlsProof, makeGeneratorVK } from "./PilotGroth16VerifierBLS.test";

describe("PilotGovernedRegistry (Router + QuorumCheckpoint + BLS12-381 / BN254)", () => {
  const TIMELOCK = 3600;
  const TENANT = ethers.keccak256(ethers.toUtf8Bytes("vasp-governed"));
  const ISSUER_SCOPE = ethers.keccak256(ethers.toUtf8Bytes("issuer-root:1"));
  const SANCTIONS_SCOPE = ethers.keccak256(ethers.toUtf8Bytes("sanctions-root:1"));
  const SELECTOR_BN254 = ethers.keccak256(ethers.toUtf8Bytes("pilot-v3-bn254"));
  const SELECTOR_BLS = ethers.keccak256(ethers.toUtf8Bytes("pilot-v3-bls12381"));
  const RECEIPT_1 = ethers.keccak256(ethers.toUtf8Bytes("receipt-1"));
  const RECEIPT_2 = ethers.keccak256(ethers.toUtf8Bytes("receipt-2"));
  const ISSUER_ROOT = 1001n;
  const SANCTIONS_ROOT = 2002n;
  const PROOF_A: [bigint, bigint] = [1n, 2n];
  const PROOF_B: [[bigint, bigint], [bigint, bigint]] = [
    [3n, 4n],
    [5n, 6n],
  ];
  const PROOF_C: [bigint, bigint] = [7n, 8n];

  async function deployStack() {
    const [admin, pauser, mirrorer, op1, op2, op3] = await ethers.getSigners();
    const Router = await ethers.getContractFactory("PilotVerifierRouter");
    const router = await Router.deploy(admin.address, TIMELOCK);
    const Quorum = await ethers.getContractFactory("PilotQuorumCheckpoint");
    const quorum = await Quorum.deploy(admin.address);
    const Registry = await ethers.getContractFactory("PilotGovernedRegistry");
    const registry = await Registry.deploy(admin.address, await router.getAddress(), await quorum.getAddress());

    await registry.grantRole(await registry.PAUSER_ROLE(), pauser.address);
    await registry.grantRole(await registry.MIRROR_ROLE(), mirrorer.address);

    // Register & activate BN254 mock verifier + REAL 8-signal EIP-2537 BLS12-381 verifier!
    const Mock = await ethers.getContractFactory("MockPilotVerifier");
    const bnVerifier = await Mock.deploy(ethers.keccak256(ethers.toUtf8Bytes("bn-manifest")));
    const Bls = await ethers.getContractFactory("PilotGroth16VerifierBLS");
    const blsVerifier = await Bls.deploy(makeGeneratorVK(), ethers.keccak256(ethers.toUtf8Bytes("bls-manifest")));

    await router.registerVerifier(SELECTOR_BN254, await bnVerifier.getAddress(), "bn254-v3");
    await router.registerVerifier(SELECTOR_BLS, await blsVerifier.getAddress(), "bls12381-v3");
    await time.increase(TIMELOCK);
    await router.activateVerifier(SELECTOR_BN254);
    await router.activateVerifier(SELECTOR_BLS);

    // Configure 2-of-3 quorum and publish issuer + sanctions roots
    await quorum.configureQuorum(TENANT, [op1.address, op2.address, op3.address], 2);
    const now = await time.latest();
    const issuerInput = {
      tenantHash: TENANT,
      rootScope: ISSUER_SCOPE,
      snapshotDigest: ethers.keccak256(ethers.toUtf8Bytes("issuer-snap-1")),
      root: ISSUER_ROOT,
      expectedRevision: 0n,
      approvalRevision: 1n,
      validFrom: BigInt(now - 60),
      validUntil: BigInt(now + 3600),
    };
    const sanctionsInput = {
      tenantHash: TENANT,
      rootScope: SANCTIONS_SCOPE,
      snapshotDigest: ethers.keccak256(ethers.toUtf8Bytes("sanctions-snap-1")),
      root: SANCTIONS_ROOT,
      expectedRevision: 0n,
      approvalRevision: 1n,
      validFrom: BigInt(now - 60),
      validUntil: BigInt(now + 3600),
    };
    await quorum.connect(op1).attest(issuerInput);
    await quorum.connect(op2).attest(issuerInput);
    await quorum.connect(op1).attest(sanctionsInput);
    await quorum.connect(op2).attest(sanctionsInput);

    return { registry, router, quorum, bnVerifier, blsVerifier, admin, pauser, mirrorer, op1, op2, op3 };
  }

  async function makeSignals(registryAddr: string, nullifier = 999n, overrides: Partial<Record<number, bigint>> = {}) {
    const now = BigInt(await time.latest());
    const chainId = (await ethers.provider.getNetwork()).chainId;
    const signals: [bigint, bigint, bigint, bigint, bigint, bigint, bigint, bigint] = [
      777n,
      ISSUER_ROOT,
      SANCTIONS_ROOT,
      nullifier,
      now,
      now + 300n,
      chainId,
      BigInt(registryAddr),
    ];
    for (const [idx, val] of Object.entries(overrides)) {
      signals[Number(idx)] = val!;
    }
    return signals;
  }

  it("rejects invalid constructor dependencies", async () => {
    const [admin, eoa] = await ethers.getSigners();
    const Router = await ethers.getContractFactory("PilotVerifierRouter");
    const router = await Router.deploy(admin.address, TIMELOCK);
    const Registry = await ethers.getContractFactory("PilotGovernedRegistry");
    await expect(Registry.deploy(admin.address, ethers.ZeroAddress, await router.getAddress())).to.be.revertedWithCustomError(
      Registry,
      "InvalidDependency"
    );
    await expect(Registry.deploy(admin.address, eoa.address, await router.getAddress())).to.be.revertedWithCustomError(
      Registry,
      "InvalidDependency"
    );
    await expect(Registry.deploy(admin.address, await router.getAddress(), ethers.ZeroAddress)).to.be.revertedWithCustomError(
      Registry,
      "InvalidDependency"
    );
    await expect(Registry.deploy(admin.address, await router.getAddress(), eoa.address)).to.be.revertedWithCustomError(
      Registry,
      "InvalidDependency"
    );
  });

  it("verifies and mirrors BOTH BN254 and REAL EIP-2537 BLS12-381 proofs against live quorum roots", async () => {
    const { registry, mirrorer } = await deployStack();
    const regAddr = await registry.getAddress();

    // 1. BN254 path through PilotVerifierRouter
    const sigBn = await makeSignals(regAddr, 10001n);
    const inputBn = {
      tenantHash: TENANT,
      issuerRootScope: ISSUER_SCOPE,
      sanctionsRootScope: SANCTIONS_SCOPE,
      receiptId: RECEIPT_1,
      selector: SELECTOR_BN254,
    };
    await expect(
      registry.connect(mirrorer).verifyAndMirrorBN254(inputBn, PROOF_A, PROOF_B, PROOF_C, sigBn)
    ).to.emit(registry, "GovernedReceiptMirrored");
    const storedBn = await registry.getReceipt(TENANT, RECEIPT_1);
    expect(storedBn.authorizationNullifier).to.equal(10001n);
    expect(storedBn.issuerRevision).to.equal(1n);
    expect(storedBn.sanctionsRevision).to.equal(1n);

    // 2. REAL EIP-2537 BLS12-381 path through PilotVerifierRouter.verifyProofBytes -> PilotGroth16VerifierBLS!
    const sigBls = await makeSignals(regAddr, 20002n);
    const blsProof = await buildValidBlsProof(sigBls);
    const inputBls = {
      tenantHash: TENANT,
      issuerRootScope: ISSUER_SCOPE,
      sanctionsRootScope: SANCTIONS_SCOPE,
      receiptId: RECEIPT_2,
      selector: SELECTOR_BLS,
    };
    await expect(
      registry.connect(mirrorer).verifyAndMirrorBytes(inputBls, blsProof, sigBls)
    ).to.emit(registry, "GovernedReceiptMirrored");
    const storedBls = await registry.getReceipt(TENANT, RECEIPT_2);
    expect(storedBls.selector).to.equal(SELECTOR_BLS);
    expect(storedBls.authorizationNullifier).to.equal(20002n);

    // Duplicate receipt & duplicate nullifier both revert
    await expect(
      registry.connect(mirrorer).verifyAndMirrorBN254(inputBn, PROOF_A, PROOF_B, PROOF_C, await makeSignals(regAddr, 30003n))
    ).to.be.revertedWithCustomError(registry, "ReceiptAlreadyMirrored");
    await expect(
      registry.connect(mirrorer).verifyAndMirrorBN254(
        { ...inputBn, receiptId: ethers.keccak256(ethers.toUtf8Bytes("receipt-3")) },
        PROOF_A,
        PROOF_B,
        PROOF_C,
        sigBn
      )
    ).to.be.revertedWithCustomError(registry, "NullifierAlreadyUsed");
  });

  it("enforces fail-closed domain, window, quorum halt, stale/mismatched roots, invalid proofs, pause, and codehash pinning", async () => {
    const { registry, router, quorum, bnVerifier, pauser, mirrorer, op1, op2 } = await deployStack();
    const regAddr = await registry.getAddress();
    const baseInput = {
      tenantHash: TENANT,
      issuerRootScope: ISSUER_SCOPE,
      sanctionsRootScope: SANCTIONS_SCOPE,
      receiptId: RECEIPT_1,
      selector: SELECTOR_BN254,
    };
    const goodSig = await makeSignals(regAddr, 50001n);

    // Role checks + Pause / unpause
    await expect(registry.connect(op1).pause()).to.be.reverted;
    await expect(registry.connect(op1).unpause()).to.be.reverted;
    await expect(
      registry.connect(op1).verifyAndMirrorBN254(baseInput, PROOF_A, PROOF_B, PROOF_C, goodSig)
    ).to.be.reverted;
    await expect(
      registry.connect(op1).verifyAndMirrorBytes({ ...baseInput, selector: SELECTOR_BLS }, "0x1234", goodSig)
    ).to.be.reverted;

    await registry.connect(pauser).pause();
    await expect(
      registry.connect(mirrorer).verifyAndMirrorBN254(baseInput, PROOF_A, PROOF_B, PROOF_C, goodSig)
    ).to.be.revertedWithCustomError(registry, "EnforcedPause");
    await expect(
      registry.connect(mirrorer).verifyAndMirrorBytes({ ...baseInput, selector: SELECTOR_BLS }, "0x1234", goodSig)
    ).to.be.revertedWithCustomError(registry, "EnforcedPause");
    await registry.unpause();

    // Invalid input fields
    for (const bad of [
      { ...baseInput, tenantHash: ethers.ZeroHash },
      { ...baseInput, issuerRootScope: ethers.ZeroHash },
      { ...baseInput, sanctionsRootScope: ethers.ZeroHash },
      { ...baseInput, receiptId: ethers.ZeroHash },
      { ...baseInput, selector: ethers.ZeroHash },
    ]) {
      await expect(
        registry.connect(mirrorer).verifyAndMirrorBN254(bad, PROOF_A, PROOF_B, PROOF_C, goodSig)
      ).to.be.revertedWithCustomError(registry, "InvalidInput");
    }

    // Domain mismatch (wrong chain ID or wrong registry address)
    await expect(
      registry.connect(mirrorer).verifyAndMirrorBN254(baseInput, PROOF_A, PROOF_B, PROOF_C, await makeSignals(regAddr, 50001n, { 6: 1n }))
    ).to.be.revertedWithCustomError(registry, "DomainMismatch");
    await expect(
      registry.connect(mirrorer).verifyAndMirrorBN254(baseInput, PROOF_A, PROOF_B, PROOF_C, await makeSignals(regAddr, 50001n, { 7: 1n }))
    ).to.be.revertedWithCustomError(registry, "DomainMismatch");

    // Proof window / nullifier checks
    const now = BigInt(await time.latest());
    for (const ov of [
      { 3: 0n },
      { 4: 0n },
      { 4: now, 5: now },
      { 4: now, 5: now + 301n },
      { 4: now - 200n, 5: now - 10n },
      // evaluated_at in the future
      { 4: now + 100n, 5: now + 200n },
    ]) {
      await expect(
        registry.connect(mirrorer).verifyAndMirrorBN254(baseInput, PROOF_A, PROOF_B, PROOF_C, await makeSignals(regAddr, 50001n, ov))
      ).to.be.revertedWithCustomError(registry, "InvalidProofWindow");
    }

    // Root not current (unknown scope) & root mismatch
    await expect(
      registry.connect(mirrorer).verifyAndMirrorBN254(
        { ...baseInput, issuerRootScope: ethers.keccak256(ethers.toUtf8Bytes("missing")) },
        PROOF_A,
        PROOF_B,
        PROOF_C,
        goodSig
      )
    ).to.be.revertedWithCustomError(registry, "RootNotCurrent");
    await expect(
      registry.connect(mirrorer).verifyAndMirrorBN254(
        { ...baseInput, sanctionsRootScope: ethers.keccak256(ethers.toUtf8Bytes("missing")) },
        PROOF_A,
        PROOF_B,
        PROOF_C,
        goodSig
      )
    ).to.be.revertedWithCustomError(registry, "RootNotCurrent");
    await expect(
      registry.connect(mirrorer).verifyAndMirrorBN254(baseInput, PROOF_A, PROOF_B, PROOF_C, await makeSignals(regAddr, 50001n, { 1: 99999n }))
    ).to.be.revertedWithCustomError(registry, "RootMismatch");
    await expect(
      registry.connect(mirrorer).verifyAndMirrorBN254(baseInput, PROOF_A, PROOF_B, PROOF_C, await makeSignals(regAddr, 50001n, { 2: 99999n }))
    ).to.be.revertedWithCustomError(registry, "RootMismatch");

    // A proof evaluated before the root head became valid is refused.
    await expect(
      registry
        .connect(mirrorer)
        .verifyAndMirrorBN254(baseInput, PROOF_A, PROOF_B, PROOF_C, await makeSignals(regAddr, 50001n, { 4: now - 120n, 5: now + 100n }))
    ).to.be.revertedWithCustomError(registry, "RootNotCurrent");

    // Invalid BN254 and invalid BLS proofs revert ProofInvalid
    await bnVerifier.setResult(false);
    await expect(
      registry.connect(mirrorer).verifyAndMirrorBN254(baseInput, PROOF_A, PROOF_B, PROOF_C, goodSig)
    ).to.be.revertedWithCustomError(registry, "ProofInvalid");
    await bnVerifier.setResult(true);

    const wrongBlsProof = await buildValidBlsProof(await makeSignals(regAddr, 50002n));
    await expect(
      registry.connect(mirrorer).verifyAndMirrorBytes({ ...baseInput, selector: SELECTOR_BLS }, wrongBlsProof, goodSig)
    ).to.be.revertedWithCustomError(registry, "ProofInvalid");

    // Quorum disagreement automatically halts registry mirroring!
    const t = BigInt(await time.latest());
    await quorum.connect(op1).attest({
      tenantHash: TENANT,
      rootScope: SANCTIONS_SCOPE,
      snapshotDigest: ethers.keccak256(ethers.toUtf8Bytes("conflict-a")),
      root: 8888n,
      expectedRevision: 1n,
      approvalRevision: 2n,
      validFrom: t - 10n,
      validUntil: t + 3600n,
    });
    await quorum.connect(op2).attest({
      tenantHash: TENANT,
      rootScope: SANCTIONS_SCOPE,
      snapshotDigest: ethers.keccak256(ethers.toUtf8Bytes("conflict-b")),
      root: 9999n,
      expectedRevision: 1n,
      approvalRevision: 2n,
      validFrom: t - 10n,
      validUntil: t + 3600n,
    });
    await expect(
      registry.connect(mirrorer).verifyAndMirrorBN254(baseInput, PROOF_A, PROOF_B, PROOF_C, await makeSignals(regAddr, 50003n))
    ).to.be.revertedWithCustomError(registry, "QuorumHalted");

    // Dependency codehash tamper check (both router & quorum)
    await ethers.provider.send("hardhat_setCode", [await router.getAddress(), "0x60016000526001601ff3"]);
    await expect(
      registry.connect(mirrorer).verifyAndMirrorBN254(baseInput, PROOF_A, PROOF_B, PROOF_C, await makeSignals(regAddr, 50004n))
    ).to.be.revertedWithCustomError(registry, "DependencyCodeChanged");

    // Deploy fresh instance to test quorum codehash tamper too
    const fresh = await deployStack();
    const freshAddr = await fresh.registry.getAddress();
    await ethers.provider.send("hardhat_setCode", [await fresh.quorum.getAddress(), "0x60016000526001601ff3"]);
    await expect(
      fresh.registry.connect(fresh.mirrorer).verifyAndMirrorBN254(
        baseInput,
        PROOF_A,
        PROOF_B,
        PROOF_C,
        await makeSignals(freshAddr, 50005n)
      )
    ).to.be.revertedWithCustomError(fresh.registry, "DependencyCodeChanged");
  });

  it("refuses quorum root heads after their validUntil even if nobody re-attests", async () => {
    const { registry, mirrorer } = await deployStack();
    const regAddr = await registry.getAddress();
    const input = {
      tenantHash: TENANT,
      issuerRootScope: ISSUER_SCOPE,
      sanctionsRootScope: SANCTIONS_SCOPE,
      receiptId: RECEIPT_1,
      selector: SELECTOR_BN254,
    };
    // Heads were attested with validUntil = attest time + 3600. Move past it.
    await time.increase(3601);
    await expect(
      registry.connect(mirrorer).verifyAndMirrorBN254(input, PROOF_A, PROOF_B, PROOF_C, await makeSignals(regAddr, 60001n))
    ).to.be.revertedWithCustomError(registry, "RootNotCurrent");
  });

  it("deploys the governed stack via deployPilotGoverned and rejects mainnet or invalid timelock", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "cp-gov-deploy-"));
    const manifestPath = path.join(tmpDir, "governed.json");
    try {
      const manifest = await deployPilotGoverned(ethers, {
        networkName: "hardhat",
        minTimelockSeconds: 3600,
        manifestOutPath: manifestPath,
      });
      expect(manifest.schema).to.equal(PILOT_GOVERNED_MANIFEST_SCHEMA);
      expect(fs.existsSync(manifestPath)).to.equal(true);
      const reg = await ethers.getContractAt("PilotGovernedRegistry", manifest.contracts.PilotGovernedRegistry);
      expect(await reg.router()).to.equal(manifest.contracts.PilotVerifierRouter);
      expect(await reg.quorumCheckpoint()).to.equal(manifest.contracts.PilotQuorumCheckpoint);

      await expect(deployPilotGoverned(ethers, { networkName: "ethereum-mainnet" })).to.be.rejectedWith(/mainnet/i);
      await expect(deployPilotGoverned(ethers, { networkName: "hardhat", minTimelockSeconds: 0 })).to.be.rejectedWith(
        /positive integer/i
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
