import { expect } from "chai";
import { ethers, network } from "hardhat";
import fs from "node:fs";
import path from "node:path";
import { createHash } from "node:crypto";
import type { PilotGroth16Verifier } from "../typechain-types/contracts/PilotGroth16Verifier";

const Q = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;
const R = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
type G1 = [string, string];
type G2 = [G1, G1];
const g1 = (p: string[]): G1 => [p[0], p[1]];
const g2 = (p: string[][]): G2 => [[p[0][1], p[0][0]], [p[1][1], p[1][0]]];
const hash = (b: Buffer) => createHash("sha256").update(b).digest("hex");
const location = process.env.CLEARPROOF_PILOT_TEST_ARTIFACTS;

(location ? describe : describe.skip)("PilotGroth16Verifier real development pairing", function () {
  this.timeout(120000);
  async function fixture() {
    const directory = path.resolve(location!);
    const manifest = JSON.parse(fs.readFileSync(path.join(directory, "manifest.json"), "utf8"));
    const rawKey = fs.readFileSync(path.join(directory, "verification-key.json"));
    expect(manifest.proof_profile).to.equal("pilot-transfer-v3");
    expect(manifest.verification_key.filename).to.equal("verification-key.json");
    expect(manifest.verification_key.sha256).to.equal(hash(rawKey));
    expect(manifest.verification_key.size).to.equal(rawKey.length);
    const pin = fs.readFileSync(path.join(directory, "development-manifest-pin.txt"), "utf8").trim();
    expect(pin).to.match(/^[0-9a-f]{64}$/);
    const context = JSON.parse(fs.readFileSync(path.join(directory, "synthetic-context.json"), "utf8"));
    expect(context.artifact_manifest_digest).to.equal(pin);
    const vk = JSON.parse(rawKey.toString("utf8"));
    expect([vk.protocol, vk.curve, vk.nPublic, vk.IC.length]).to.deep.equal(["groth16", "bn128", 8, 9]);
    const key = { alpha: g1(vk.vk_alpha_1), beta: g2(vk.vk_beta_2), gamma: g2(vk.vk_gamma_2),
      delta: g2(vk.vk_delta_2), ic: vk.IC.map(g1) as PilotGroth16Verifier.VerificationKeyStruct["ic"] };
    const factory = await ethers.getContractFactory("PilotGroth16Verifier");
    const contract = await factory.deploy(key, "0x" + pin);
    const proof = JSON.parse(fs.readFileSync(path.join(directory, "proof.json"), "utf8"));
    const signals: string[] = JSON.parse(fs.readFileSync(path.join(directory, "public.json"), "utf8"));
    const expected = JSON.parse(fs.readFileSync(path.join(directory, "expected-public.json"), "utf8"));
    expect(signals).to.deep.equal(expected);
    return { contract, factory, key, pin, proof, signals, vk,
      a: g1(proof.pi_a), b: g2(proof.pi_b), c: g1(proof.pi_c) };
  }

  it("matches snarkjs on the Python-tested proof and each changed public signal", async function () {
    const { contract, key, pin, proof, signals, vk, a, b, c } = await fixture();
    const { groth16 } = require("snarkjs");
    expect(await contract.assurance()).to.equal("development-unapproved");
    expect(await contract.proofProfile()).to.equal("pilot-transfer-v3");
    expect(await contract.artifactManifestDigest()).to.equal("0x" + pin);
    const commitment = ethers.keccak256(ethers.AbiCoder.defaultAbiCoder().encode(
      ["tuple(uint256[2] alpha,uint256[2][2] beta,uint256[2][2] gamma,uint256[2][2] delta,uint256[2][9] ic)"], [key]));
    expect(await contract.verificationKeyCommitment()).to.equal(commitment);
    expect(await groth16.verify(vk, signals, proof)).to.equal(true);
    expect(await contract.verifyProof(a, b, c, signals)).to.equal(true);
    for (let i = 0; i < 8; i++) {
      const changed = [...signals]; changed[i] = ((BigInt(changed[i]) + 1n) % R).toString();
      expect(await groth16.verify(vk, changed, proof)).to.equal(false);
      expect(await contract.verifyProof(a, b, c, changed)).to.equal(false);
    }
    // Pairing is read-only: repeated inspection does not spend a nullifier.
    expect(await contract.verifyProof(a, b, c, signals)).to.equal(true);
  });

  it("rejects wrong proof points, noncanonical coordinates/scalars and legacy ABI input", async function () {
    const { contract, proof, signals, vk, a, b, c } = await fixture();
    const { groth16 } = require("snarkjs");
    const negativeC: G1 = [c[0], (Q - BigInt(c[1])).toString()];
    expect(await groth16.verify(vk, signals, { ...proof, pi_c: [...negativeC, "1"] })).to.equal(false);
    expect(await contract.verifyProof(a, b, negativeC, signals)).to.equal(false);
    for (const [badA, badB, badC] of [
      [[a[0], (BigInt(a[1]) + Q).toString()], b, c],
      [a, [[Q.toString(), b[0][1]], b[1]], c],
      [a, b, [Q.toString(), c[1]]],
    ]) {
      await expect(contract.verifyProof(badA as any, badB as any, badC as any, signals))
        .to.be.revertedWithCustomError(contract, "InvalidCoordinate");
    }
    await expect(contract.verifyProof(["1", "1"], b, c, signals)).to.be.reverted;
    for (let i = 0; i < 8; i++) {
      const changed = [...signals]; changed[i] = R.toString();
      await expect(contract.verifyProof(a, b, c, changed)).to.be.revertedWithCustomError(contract, "NoncanonicalSignal");
    }
    let rejected = false;
    try { await contract.verifyProof(a, b, c, [...signals, ...signals]); } catch { rejected = true; }
    expect(rejected).to.equal(true);
  });

  it("rejects invalid key points and commits independently to changed key material", async function () {
    const { contract, factory, key, pin, a, b, c, signals } = await fixture();
    await expect(factory.deploy(key, ethers.ZeroHash)).to.be.revertedWithCustomError(contract, "InvalidKey");
    await expect(factory.deploy({ ...key, alpha: ["0", "0"] }, "0x" + pin))
      .to.be.revertedWithCustomError(contract, "InvalidKey");
    await expect(factory.deploy({ ...key, alpha: [Q.toString(), "1"] }, "0x" + pin))
      .to.be.revertedWithCustomError(contract, "InvalidCoordinate");
    for (const name of ["beta", "gamma", "delta"] as const) {
      await expect(factory.deploy({ ...key, [name]: [["0", "0"], ["0", "0"]] }, "0x" + pin))
        .to.be.revertedWithCustomError(contract, "InvalidKey");
      await expect(factory.deploy({ ...key, [name]: [["1", "1"], ["1", "1"]] }, "0x" + pin))
        .to.be.revertedWith("Pairing: ecpairing failed");
    }
    await expect(factory.deploy({ ...key, alpha: ["1", "1"] }, "0x" + pin))
      .to.be.revertedWith("Pairing: ecmul failed");
    expect(await contract.verifyProof(a, b, c, signals)).to.equal(true);
    const changed = { ...key, alpha: g1([key.alpha[0], (Q - BigInt(key.alpha[1])).toString()]) };
    const other = await factory.deploy(changed, "0x" + pin);
    expect(await other.verificationKeyCommitment()).not.to.equal(await contract.verificationKeyCommitment());
    expect(await other.verifyProof(a, b, c, signals)).to.equal(false);
  });

  it("rejects a false pairing-precompile result during key validation", async function () {
    const { contract, factory, key, pin, a, b, c, signals } = await fixture();
    type Override = (address: Buffer, data: Buffer) => Promise<
      { result: Buffer; shouldRevert: boolean; gas: bigint } | undefined>;
    type Provider = {
      _wrapped?: Provider;
      _callOverrideCallback?: Override;
      _setCallOverrideCallback?: (callback: Override) => Promise<void>;
    };
    // Hardhat's EDR test hook: override only the dependency, never contract state.
    let provider = network.provider as unknown as Provider;
    while (!provider._setCallOverrideCallback && provider._wrapped) provider = provider._wrapped;
    if (!provider._setCallOverrideCallback) throw new Error("Hardhat EDR call override hook unavailable");
    const previous = provider._callOverrideCallback;
    let intercepted = 0;
    try {
      await provider._setCallOverrideCallback(async (address, data) => {
        if (BigInt("0x" + address.toString("hex")) === 8n) {
          intercepted++;
          return { result: Buffer.alloc(32), shouldRevert: false, gas: 0n };
        }
        return previous?.(address, data);
      });
      await expect(factory.deploy(key, "0x" + pin)).to.be.revertedWithCustomError(contract, "InvalidKey");
      expect(intercepted).to.be.greaterThan(0);
    } finally {
      await provider._setCallOverrideCallback(previous ?? (async () => undefined));
    }
    expect(await contract.verifyProof(a, b, c, signals)).to.equal(true);
  });

});

describe("PilotGroth16Verifier immutable key unit checks", function () {
  const P1: G1 = ["1", "2"];
  const negP1: G1 = ["1", (Q - 2n).toString()];
  // EVM precompile order for the BN254 G2 generator P2 and its negation -P2.
  const P2: G2 = [
    [
      "11559732032986387107991004021392285783925812861821192530917403151452391805634",
      "10857046999023057135944570762232829481370756359578518086990519993285655852781",
    ],
    [
      "4082367875863433681332203403145435568316851327593401208105741076214120093531",
      "8495653923123431417604973247489272438418190587263600148770280649306958101930",
    ],
  ];
  const negP2: G2 = [
    P2[0],
    [(Q - BigInt(P2[1][0])).toString(), (Q - BigInt(P2[1][1])).toString()],
  ];

  async function deploySynthetic() {
    const manifestDigest = ethers.id("synthetic-manifest");
    const key: PilotGroth16Verifier.VerificationKeyStruct = {
      alpha: P1,
      beta: P2,
      gamma: P2,
      delta: negP2,
      ic: Array(9).fill(P1) as PilotGroth16Verifier.VerificationKeyStruct["ic"],
    };
    const factory = await ethers.getContractFactory("PilotGroth16Verifier");
    const contract = await factory.deploy(key, manifestDigest);
    return { contract, factory, key, manifestDigest };
  }

  it("rejects degenerate verifying keys where gamma == delta", async function () {
    const { factory, key, manifestDigest } = await deploySynthetic();
    await expect(factory.deploy({ ...key, delta: key.gamma }, manifestDigest)).to.be.revertedWithCustomError(
      factory,
      "InvalidKey",
    );
  });

  it("verifies pairings with immutable VK coordinates and preserves metadata/commitment", async function () {
    const { contract, key, manifestDigest } = await deploySynthetic();
    expect(await contract.assurance()).to.equal("development-unapproved");
    expect(await contract.proofProfile()).to.equal("pilot-transfer-v3");
    expect(await contract.artifactManifestDigest()).to.equal(manifestDigest);
    const commitment = ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(
        ["tuple(uint256[2] alpha,uint256[2][2] beta,uint256[2][2] gamma,uint256[2][2] delta,uint256[2][9] ic)"],
        [key],
      ),
    );
    expect(await contract.verificationKeyCommitment()).to.equal(commitment);

    const zeroSignals = Array(8).fill("0");
    // e(-P1, P2) * e(P1, P2) * e(P1, P2) * e(P1, -P2) == 1
    expect(await contract.verifyProof(P1, P2, P1, zeroSignals)).to.equal(true);
    // Changing any single public signal from 0 to 1 adds ic[i+1]=P1, breaking the pairing.
    for (let i = 0; i < 8; i++) {
      const changed = [...zeroSignals];
      changed[i] = "1";
      expect(await contract.verifyProof(P1, P2, P1, changed)).to.equal(false);
    }
    // Mutating alpha, beta, gamma/delta or ic[0] in the immutable VK changes the pairing outcome.
    const { factory } = await deploySynthetic();
    for (const mutated of [
      { ...key, alpha: negP1 },
      { ...key, beta: negP2 },
      { ...key, ic: [negP1, ...key.ic.slice(1)] as PilotGroth16Verifier.VerificationKeyStruct["ic"] },
    ]) {
      const other = await factory.deploy(mutated, manifestDigest);
      expect(await other.verifyProof(P1, P2, P1, zeroSignals)).to.equal(false);
    }
    // With signals[0]=1, vkX = 2*P1 != C = P1: swapping gamma/delta breaks e(-2*P1, P2)*e(P1, P2)*e(2*P1, gamma)*e(P1, delta).
    const twoP1: G1 = [
      "1368015179489954701390400359078579693043519447331113978918064868415326638035",
      "9918110051302171585080402603319702774565515993150576347155970296011118125764",
    ];
    const oneSignals = ["1", ...Array(7).fill("0")];
    expect(await contract.verifyProof(twoP1, P2, P1, oneSignals)).to.equal(true);
    const swapped = await factory.deploy({ ...key, gamma: negP2, delta: P2 }, manifestDigest);
    expect(await swapped.verifyProof(twoP1, P2, P1, oneSignals)).to.equal(false);
  });

  it("enforces < Q bounds on calldata proof points and < R bounds on public signals", async function () {
    const { contract } = await deploySynthetic();
    const zeroSignals = Array(8).fill("0");
    for (const [badA, badB, badC] of [
      [[P1[0], (BigInt(P1[1]) + Q).toString()], P2, negP1],
      [P1, [[Q.toString(), P2[0][1]], P2[1]], negP1],
      [P1, P2, [Q.toString(), negP1[1]]],
    ]) {
      await expect(contract.verifyProof(badA as G1, badB as G2, badC as G1, zeroSignals))
        .to.be.revertedWithCustomError(contract, "InvalidCoordinate");
    }
    for (let i = 0; i < 8; i++) {
      const badSignals = [...zeroSignals];
      badSignals[i] = R.toString();
      await expect(contract.verifyProof(P1, P2, negP1, badSignals))
        .to.be.revertedWithCustomError(contract, "NoncanonicalSignal");
    }
  });
});
