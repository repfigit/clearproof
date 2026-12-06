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
    await registry.setTenantScopes(TENANT, ISSUER_SCOPE, SANCTIONS_SCOPE);
    await registry.setSelectorAllowed(SELECTOR_BN254, true);
    await registry.setSelectorAllowed(SELECTOR_BLS, true);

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
    expect(storedBn.issuerRootScope).to.equal(ISSUER_SCOPE);
    expect(storedBn.sanctionsRootScope).to.equal(SANCTIONS_SCOPE);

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

    // Root not current (pinned scope with no quorum head) & root mismatch
    const MISSING = ethers.keccak256(ethers.toUtf8Bytes("missing"));
    await registry.setTenantScopes(TENANT, MISSING, SANCTIONS_SCOPE);
    await expect(
      registry.connect(mirrorer).verifyAndMirrorBN254(
        { ...baseInput, issuerRootScope: MISSING },
        PROOF_A,
        PROOF_B,
        PROOF_C,
        goodSig
      )
    ).to.be.revertedWithCustomError(registry, "RootNotCurrent");
    await registry.setTenantScopes(TENANT, ISSUER_SCOPE, MISSING);
    await expect(
      registry.connect(mirrorer).verifyAndMirrorBN254(
        { ...baseInput, sanctionsRootScope: MISSING },
        PROOF_A,
        PROOF_B,
        PROOF_C,
        goodSig
      )
    ).to.be.revertedWithCustomError(registry, "RootNotCurrent");
    await registry.setTenantScopes(TENANT, ISSUER_SCOPE, SANCTIONS_SCOPE);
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

  it("binds mirrors to admin-pinned tenant scopes and allowlisted selectors", async () => {
    const { registry, quorum, mirrorer, op1, op2 } = await deployStack();
    const regAddr = await registry.getAddress();
    const OTHER_TENANT = ethers.keccak256(ethers.toUtf8Bytes("vasp-other"));
    const ROGUE_SCOPE = ethers.keccak256(ethers.toUtf8Bytes("rogue-scope"));
    const baseInput = {
      tenantHash: TENANT,
      issuerRootScope: ISSUER_SCOPE,
      sanctionsRootScope: SANCTIONS_SCOPE,
      receiptId: RECEIPT_1,
      selector: SELECTOR_BN254,
    };

    // Setters: admin only, zero and identical scopes rejected, events emitted.
    expect(await registry.hasRole(await registry.MIRROR_ROLE(), mirrorer.address)).to.equal(true);
    await expect(
      registry.connect(mirrorer).setTenantScopes(OTHER_TENANT, ISSUER_SCOPE, SANCTIONS_SCOPE)
    ).to.be.revertedWithCustomError(registry, "AccessControlUnauthorizedAccount");
    await expect(registry.connect(mirrorer).setSelectorAllowed(SELECTOR_BN254, false)).to.be.revertedWithCustomError(
      registry,
      "AccessControlUnauthorizedAccount"
    );
    for (const [t, i, sc] of [
      [ethers.ZeroHash, ISSUER_SCOPE, SANCTIONS_SCOPE],
      [OTHER_TENANT, ethers.ZeroHash, SANCTIONS_SCOPE],
      [OTHER_TENANT, ISSUER_SCOPE, ethers.ZeroHash],
      [OTHER_TENANT, ISSUER_SCOPE, ISSUER_SCOPE],
    ]) {
      await expect(registry.setTenantScopes(t, i, sc)).to.be.revertedWithCustomError(registry, "InvalidInput");
    }
    await expect(registry.setSelectorAllowed(ethers.ZeroHash, true)).to.be.revertedWithCustomError(
      registry,
      "InvalidInput"
    );
    expect(await registry.issuerRootScopes(TENANT)).to.equal(ISSUER_SCOPE);
    expect(await registry.sanctionsRootScopes(TENANT)).to.equal(SANCTIONS_SCOPE);
    expect(await registry.allowedSelectors(SELECTOR_BN254)).to.equal(true);

    // A tenant with no pinned scopes cannot be mirrored, even with live quorum heads.
    const t = BigInt(await time.latest());
    await quorum.configureQuorum(OTHER_TENANT, [op1.address, op2.address], 2);
    for (const [scope, root] of [
      [ISSUER_SCOPE, ISSUER_ROOT],
      [SANCTIONS_SCOPE, SANCTIONS_ROOT],
    ] as const) {
      const attestation = {
        tenantHash: OTHER_TENANT,
        rootScope: scope,
        snapshotDigest: ethers.keccak256(ethers.toUtf8Bytes(`other-${scope}`)),
        root,
        expectedRevision: 0n,
        approvalRevision: 1n,
        validFrom: t - 10n,
        validUntil: t + 3600n,
      };
      await quorum.connect(op1).attest(attestation);
      await quorum.connect(op2).attest(attestation);
    }
    expect(await quorum.isCurrent(OTHER_TENANT, ISSUER_SCOPE)).to.equal(true);
    await expect(
      registry
        .connect(mirrorer)
        .verifyAndMirrorBN254({ ...baseInput, tenantHash: OTHER_TENANT }, PROOF_A, PROOF_B, PROOF_C, await makeSignals(regAddr, 70001n))
    ).to.be.revertedWithCustomError(registry, "ScopesNotPinned");

    // A mirrorer cannot substitute another quorum scope for a pinned one.
    await expect(
      registry
        .connect(mirrorer)
        .verifyAndMirrorBN254({ ...baseInput, issuerRootScope: ROGUE_SCOPE }, PROOF_A, PROOF_B, PROOF_C, await makeSignals(regAddr, 70002n))
    ).to.be.revertedWithCustomError(registry, "ScopeMismatch");
    await expect(
      registry
        .connect(mirrorer)
        .verifyAndMirrorBN254({ ...baseInput, sanctionsRootScope: ROGUE_SCOPE }, PROOF_A, PROOF_B, PROOF_C, await makeSignals(regAddr, 70003n))
    ).to.be.revertedWithCustomError(registry, "ScopeMismatch");
    // Swapping the two pinned scopes is a mismatch too.
    await expect(
      registry
        .connect(mirrorer)
        .verifyAndMirrorBN254(
          { ...baseInput, issuerRootScope: SANCTIONS_SCOPE, sanctionsRootScope: ISSUER_SCOPE },
          PROOF_A,
          PROOF_B,
          PROOF_C,
          await makeSignals(regAddr, 70004n)
        )
    ).to.be.revertedWithCustomError(registry, "ScopeMismatch");

    // Selectors not on the admin allowlist are refused.
    await expect(registry.setSelectorAllowed(SELECTOR_BN254, false))
      .to.emit(registry, "SelectorAllowed")
      .withArgs(SELECTOR_BN254, false);
    await expect(
      registry.connect(mirrorer).verifyAndMirrorBN254(baseInput, PROOF_A, PROOF_B, PROOF_C, await makeSignals(regAddr, 70005n))
    ).to.be.revertedWithCustomError(registry, "SelectorNotAllowed");
    await registry.setSelectorAllowed(SELECTOR_BN254, true);

    // Pinning the other tenant enables it, and the receipt records the pinned scopes.
    await expect(registry.setTenantScopes(OTHER_TENANT, ISSUER_SCOPE, SANCTIONS_SCOPE))
      .to.emit(registry, "TenantScopesPinned")
      .withArgs(OTHER_TENANT, ISSUER_SCOPE, SANCTIONS_SCOPE);
    await expect(
      registry
        .connect(mirrorer)
        .verifyAndMirrorBN254({ ...baseInput, tenantHash: OTHER_TENANT }, PROOF_A, PROOF_B, PROOF_C, await makeSignals(regAddr, 70006n))
    ).to.emit(registry, "GovernedReceiptMirrored");
    const stored = await registry.getReceipt(OTHER_TENANT, RECEIPT_1);
    expect(stored.issuerRootScope).to.equal(ISSUER_SCOPE);
    expect(stored.sanctionsRootScope).to.equal(SANCTIONS_SCOPE);
  });

  it("refuses a proof evaluated before the sanctions head became valid even if the issuer head was", async () => {
    const { registry, quorum, mirrorer, op1, op2 } = await deployStack();
    const regAddr = await registry.getAddress();
    const now = BigInt(await time.latest());
    const next = {
      tenantHash: TENANT,
      rootScope: SANCTIONS_SCOPE,
      snapshotDigest: ethers.keccak256(ethers.toUtf8Bytes("sanctions-snap-2")),
      root: SANCTIONS_ROOT,
      expectedRevision: 1n,
      approvalRevision: 2n,
      validFrom: now,
      validUntil: now + 3600n,
    };
    await quorum.connect(op1).attest(next);
    await quorum.connect(op2).attest(next);
    const input = {
      tenantHash: TENANT,
      issuerRootScope: ISSUER_SCOPE,
      sanctionsRootScope: SANCTIONS_SCOPE,
      receiptId: RECEIPT_1,
      selector: SELECTOR_BN254,
    };
    await expect(
      registry
        .connect(mirrorer)
        .verifyAndMirrorBN254(input, PROOF_A, PROOF_B, PROOF_C, await makeSignals(regAddr, 80001n, { 4: now - 30n, 5: now + 200n }))
    ).to.be.revertedWithCustomError(registry, "RootNotCurrent");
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
        skipConfirm: true,
      });
      expect(manifest.schema).to.equal(PILOT_GOVERNED_MANIFEST_SCHEMA);
      expect(manifest.status).to.equal("complete");
      expect(fs.existsSync(manifestPath)).to.equal(true);
      const reg = await ethers.getContractAt("PilotGovernedRegistry", manifest.contracts.PilotGovernedRegistry);
      expect(await reg.router()).to.equal(manifest.contracts.PilotVerifierRouter);
      expect(await reg.quorumCheckpoint()).to.equal(manifest.contracts.PilotQuorumCheckpoint);

      // W2-#11: Re-running with existing complete manifest sends ZERO transactions
      const blockAfterFull = await ethers.provider.getBlockNumber();
      const verified = await deployPilotGoverned(ethers, {
        networkName: "hardhat",
        minTimelockSeconds: 3600,
        manifestOutPath: manifestPath,
        confirm: async () => {
          throw new Error("must not prompt on complete manifest");
        },
      });
      expect(await ethers.provider.getBlockNumber()).to.equal(blockAfterFull);
      expect(verified.contracts).to.deep.equal(manifest.contracts);

      // W2-#11: Resuming an interrupted manifest (missing only PilotGovernedRegistry) deploys ONLY the missing contract
      const partial = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
      partial.status = "in-progress";
      partial.contracts.PilotGovernedRegistry = "";
      delete partial.deploymentRecords.PilotGovernedRegistry;
      fs.writeFileSync(manifestPath, JSON.stringify(partial));
      const blockBeforeResume = await ethers.provider.getBlockNumber();
      const resumed = await deployPilotGoverned(ethers, {
        networkName: "hardhat",
        minTimelockSeconds: 3600,
        manifestOutPath: manifestPath,
        skipConfirm: true,
      });
      expect(await ethers.provider.getBlockNumber()).to.equal(blockBeforeResume + 1);
      expect(resumed.contracts.PilotVerifierRouter).to.equal(manifest.contracts.PilotVerifierRouter);
      expect(resumed.contracts.PilotQuorumCheckpoint).to.equal(manifest.contracts.PilotQuorumCheckpoint);
      expect(resumed.contracts.PilotGovernedRegistry).to.not.equal(manifest.contracts.PilotGovernedRegistry);

      // W2-#11: Concurrent lockfile blocks overlapping governed deployment
      const lockPath = `${manifestPath}.lock`;
      fs.writeFileSync(lockPath, JSON.stringify({ pid: process.pid }));
      try {
        await expect(
          deployPilotGoverned(ethers, {
            networkName: "hardhat",
            minTimelockSeconds: 3600,
            manifestOutPath: manifestPath,
            skipConfirm: true,
          })
        ).to.be.rejectedWith(/already held/);
      } finally {
        fs.rmSync(lockPath, { force: true });
      }

      await expect(
        deployPilotGoverned(ethers, { networkName: "ethereum-mainnet", manifestOutPath: manifestPath, skipConfirm: true })
      ).to.be.rejectedWith(/mainnet/i);
      await expect(
        deployPilotGoverned(ethers, {
          networkName: "hardhat",
          minTimelockSeconds: 0,
          manifestOutPath: manifestPath,
          skipConfirm: true,
        })
      ).to.be.rejectedWith(/positive integer/i);
      await expect(
        deployPilotGoverned(ethers, { networkName: "hardhat", manifestOutPath: "   ", skipConfirm: true })
      ).to.be.rejectedWith(/manifestOutPath/i);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
