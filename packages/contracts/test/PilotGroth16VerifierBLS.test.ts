import { expect } from "chai";
import { ethers } from "hardhat";

const Q = BigInt(
  "0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab"
);
const R = BigInt("0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001");

function fp(hex: string | bigint): string {
  return BigInt(hex).toString(16).padStart(128, "0");
}

// Canonical BLS12-381 G1 and G2 generators in EIP-2537 encoding (128B G1, 256B G2).
export const BLS_G1 =
  "0x" +
  fp("0x17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb") +
  fp("0x08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1");

export const BLS_G2 =
  "0x" +
  fp("0x024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8") +
  fp("0x13e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e") +
  fp("0x0ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801") +
  fp("0x0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be");

export const BLS_NEG_G2 =
  "0x" +
  fp("0x024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8") +
  fp("0x13e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e") +
  fp(Q - BigInt("0x0ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801")) +
  fp(Q - BigInt("0x0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be"));

export function makeGeneratorVK() {
  return {
    alpha: BLS_G1,
    beta: BLS_G2,
    gamma: BLS_G2,
    delta: BLS_NEG_G2,
    ic: [BLS_G1, BLS_G1, BLS_G1, BLS_G1, BLS_G1, BLS_G1, BLS_G1, BLS_G1, BLS_G1] as [
      string,
      string,
      string,
      string,
      string,
      string,
      string,
      string,
      string,
    ],
  };
}

/**
 * Construct a valid 512-byte EIP-2537 BLS12-381 Groth16 proof for `makeGeneratorVK()` and
 * any 8 public signals using the EVM EIP-2537 G1MSM precompile (0x0c):
 *   vkX = (1 + sum(signals)) * G1, B = G2, C = G1, delta = -G2, A = (1 + sum(signals)) * G1
 *   => e(-A, G2) * e(G1, G2) * e(vkX, G2) * e(G1, -G2) == 1.
 */
export async function buildValidBlsProof(signals: readonly bigint[]): Promise<string> {
  let sum = 1n;
  for (const s of signals) sum = (sum + s) % R;
  const scalarHex = sum.toString(16).padStart(64, "0");
  const msmCalldata = BLS_G1 + scalarHex;
  const pointA = await ethers.provider.call({
    to: "0x000000000000000000000000000000000000000c",
    data: msmCalldata,
  });
  return "0x" + pointA.slice(2) + BLS_G2.slice(2) + BLS_G1.slice(2);
}

describe("PilotGroth16VerifierBLS (8-signal EIP-2537 BLS12-381)", () => {
  const MANIFEST = ethers.keccak256(ethers.toUtf8Bytes("pilot-bls-manifest-v1"));
  const SIGNALS: [bigint, bigint, bigint, bigint, bigint, bigint, bigint, bigint] = [
    11n,
    22n,
    33n,
    44n,
    1700000000n,
    1700000300n,
    31337n,
    123456n,
  ];

  it("validates constructor VK bounds and manifest digest", async () => {
    const Factory = await ethers.getContractFactory("PilotGroth16VerifierBLS");
    const vk = makeGeneratorVK();

    await expect(Factory.deploy(vk, ethers.ZeroHash)).to.be.revertedWithCustomError(Factory, "InvalidManifestDigest");
    await expect(Factory.deploy({ ...vk, alpha: "0x1234" }, MANIFEST)).to.be.revertedWithCustomError(
      Factory,
      "InvalidVerifyingKey"
    );
    await expect(Factory.deploy({ ...vk, alpha: "0x" + "00".repeat(128) }, MANIFEST)).to.be.revertedWithCustomError(
      Factory,
      "InvalidVerifyingKey"
    );
    await expect(Factory.deploy({ ...vk, beta: "0x1234" }, MANIFEST)).to.be.revertedWithCustomError(
      Factory,
      "InvalidVerifyingKey"
    );
    await expect(Factory.deploy({ ...vk, beta: "0x" + "00".repeat(256) }, MANIFEST)).to.be.revertedWithCustomError(
      Factory,
      "InvalidVerifyingKey"
    );
    await expect(Factory.deploy({ ...vk, gamma: "0x1234" }, MANIFEST)).to.be.revertedWithCustomError(
      Factory,
      "InvalidVerifyingKey"
    );
    await expect(Factory.deploy({ ...vk, gamma: "0x" + "00".repeat(256) }, MANIFEST)).to.be.revertedWithCustomError(
      Factory,
      "InvalidVerifyingKey"
    );
    await expect(Factory.deploy({ ...vk, delta: "0x1234" }, MANIFEST)).to.be.revertedWithCustomError(
      Factory,
      "InvalidVerifyingKey"
    );
    await expect(Factory.deploy({ ...vk, delta: "0x" + "00".repeat(256) }, MANIFEST)).to.be.revertedWithCustomError(
      Factory,
      "InvalidVerifyingKey"
    );
    await expect(Factory.deploy({ ...vk, delta: vk.gamma }, MANIFEST)).to.be.revertedWithCustomError(
      Factory,
      "InvalidVerifyingKey"
    );
    const badIcLen = { ...vk, ic: [...vk.ic] as typeof vk.ic };
    badIcLen.ic[0] = "0x1234";
    await expect(Factory.deploy(badIcLen, MANIFEST)).to.be.revertedWithCustomError(Factory, "InvalidVerifyingKey");
    const badIc = { ...vk, ic: [...vk.ic] as typeof vk.ic };
    badIc.ic[4] = "0x" + "00".repeat(128);
    await expect(Factory.deploy(badIc, MANIFEST)).to.be.revertedWithCustomError(Factory, "InvalidVerifyingKey");
  });

  it("verifies valid 8-signal EIP-2537 BLS12-381 proofs and rejects invalid/tampered/malformed inputs", async () => {
    const Factory = await ethers.getContractFactory("PilotGroth16VerifierBLS");
    const verifier = await Factory.deploy(makeGeneratorVK(), MANIFEST);

    expect(await verifier.artifactManifestDigest()).to.equal(MANIFEST);
    expect(await verifier.verificationKeyCommitment()).to.not.equal(ethers.ZeroHash);
    expect(await verifier.proofProfile()).to.equal("pilot-transfer-v3");
    expect(await verifier.curve()).to.equal("bls12-381");
    expect(await verifier.assurance()).to.equal("development-unapproved");

    const validProof = await buildValidBlsProof(SIGNALS);
    expect(await verifier.verifyProofBytes(validProof, SIGNALS)).to.equal(true);

    // Tampered signal fails pairing
    const badSignals: typeof SIGNALS = [...SIGNALS];
    badSignals[0] += 1n;
    expect(await verifier.verifyProofBytes(validProof, badSignals)).to.equal(false);

    // Wrong proof length
    await expect(verifier.verifyProofBytes("0x1234", SIGNALS)).to.be.revertedWithCustomError(
      verifier,
      "InvalidProofLength"
    );

    // Public signal >= BLS12-381 scalar field r
    const overflowSignals: typeof SIGNALS = [...SIGNALS];
    overflowSignals[2] = R;
    await expect(verifier.verifyProofBytes(validProof, overflowSignals)).to.be.revertedWithCustomError(
      verifier,
      "PublicSignalExceedsScalarField"
    );

    // Infinity points (A, B, or C all-zero)
    const zeroG1 = "00".repeat(128);
    const zeroG2 = "00".repeat(256);
    await expect(
      verifier.verifyProofBytes("0x" + zeroG1 + validProof.slice(2 + 256), SIGNALS)
    ).to.be.revertedWithCustomError(verifier, "ProofPointAtInfinity");
    await expect(
      verifier.verifyProofBytes("0x" + validProof.slice(2, 2 + 256) + zeroG2 + validProof.slice(2 + 768), SIGNALS)
    ).to.be.revertedWithCustomError(verifier, "ProofPointAtInfinity");
    await expect(
      verifier.verifyProofBytes("0x" + validProof.slice(2, 2 + 768) + zeroG1, SIGNALS)
    ).to.be.revertedWithCustomError(verifier, "ProofPointAtInfinity");

    // Non-canonical A.y (y == q and y > q on high limb)
    const aX = validProof.slice(2, 2 + 128);
    const tailBC = validProof.slice(2 + 256);
    await expect(
      verifier.verifyProofBytes("0x" + aX + fp(Q) + tailBC, SIGNALS)
    ).to.be.revertedWithCustomError(verifier, "ProofPointNotCanonical");
    await expect(
      verifier.verifyProofBytes("0x" + aX + fp(Q + (1n << 256n)) + tailBC, SIGNALS)
    ).to.be.revertedWithCustomError(verifier, "ProofPointNotCanonical");

    // Precompile failure: invalid off-curve G1 point in C causes pairing precompile (0x0f) to fail
    const offCurveG1 = fp(1n) + fp(1n);
    await expect(
      verifier.verifyProofBytes("0x" + validProof.slice(2, 2 + 768) + offCurveG1, SIGNALS)
    ).to.be.revertedWithCustomError(verifier, "PrecompileFailed");

    // Precompile failure in G1MSM (0x0c): deploy with off-curve IC[0]
    const offCurveVk = makeGeneratorVK();
    offCurveVk.ic[0] = "0x" + offCurveG1;
    const badVkVerifier = await Factory.deploy(offCurveVk, MANIFEST);
    await expect(badVkVerifier.verifyProofBytes(validProof, SIGNALS)).to.be.revertedWithCustomError(
      badVkVerifier,
      "PrecompileFailed"
    );
  });
});
