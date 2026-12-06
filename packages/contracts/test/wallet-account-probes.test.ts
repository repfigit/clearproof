import { expect } from "chai";
import fs from "fs";
import path from "path";
import { ethers, network } from "hardhat";

function extractProbeBytecode(name: string): string {
  const sourcePath = path.resolve(__dirname, "../../../src/chain/wallet_account.py");
  const content = fs.readFileSync(sourcePath, "utf-8");
  const match = content.match(new RegExp(`${name}\\s*=\\s*bytes\\.fromhex\\(([^)]+)\\)`, "m"));
  if (!match) {
    throw new Error(`Could not find ${name} in wallet_account.py`);
  }
  const chunks = Array.from(match[1].matchAll(/"([0-9a-fA-F]+)"/g), (m) => m[1]);
  if (chunks.length === 0) {
    throw new Error(`Empty bytecode chunks for ${name}`);
  }
  return "0x" + chunks.join("");
}

describe("Chain-bound deployless wallet_account.py EVM probes", function () {
  const coder = ethers.AbiCoder.defaultAbiCoder();
  const codeProbe = extractProbeBytecode("_CHAIN_BOUND_CODE_PROBE_BYTECODE");
  const erc1271Probe = extractProbeBytecode("_CHAIN_BOUND_ERC1271_PROBE_BYTECODE");
  const erc6492Probe = extractProbeBytecode("_CHAIN_BOUND_ERC6492_PROBE_BYTECODE");

  it("binds block.chainid and account code atomically for EOAs and EIP-7702 indicators", async function () {
    const [eoa] = await ethers.getSigners();
    const eoaRes = await ethers.provider.call({
      data: codeProbe + coder.encode(["address"], [eoa.address]).slice(2),
    });
    const [eoaChainId, eoaCode] = coder.decode(["uint256", "bytes"], eoaRes);
    expect(eoaChainId).to.equal(31337n);
    expect(eoaCode).to.equal("0x");

    const delegated = "0x0000000000000000000000000000000000007702";
    const indicator = "0xef01001111111111111111111111111111111111111111";
    await network.provider.send("hardhat_setCode", [delegated, indicator]);

    const delRes = await ethers.provider.call({
      data: codeProbe + coder.encode(["address"], [delegated]).slice(2),
    });
    const [delChainId, delCode] = coder.decode(["uint256", "bytes"], delRes);
    expect(delChainId).to.equal(31337n);
    expect(delCode).to.equal(indicator);
  });

  it("binds block.chainid for ERC-1271/ERC-6492 and fails closed on caller-sensitive msg.sender==0 wallets", async function () {
    const [eoa] = await ethers.getSigners();
    const digest = "0x" + "11".repeat(32);

    // EOA -> (31337, hasCode=false, valid=false)
    const eoaRes = await ethers.provider.call({
      data: erc1271Probe + coder.encode(["address", "bytes32", "bytes"], [eoa.address, digest, "0x1234"]).slice(2),
    });
    expect(coder.decode(["uint256", "bool", "bool"], eoaRes)).to.deep.equal([31337n, false, false]);

    // Standard ERC-1271 wallet returning 0x1626ba7e -> (31337, hasCode=true, valid=true)
    const validWallet = "0x0000000000000000000000000000000000001271";
    await network.provider.send("hardhat_setCode", [validWallet, "0x631626ba7e60e01b60005260206000f3"]);
    const validRes = await ethers.provider.call({
      data: erc1271Probe + coder.encode(["address", "bytes32", "bytes"], [validWallet, digest, "0x1234"]).slice(2),
    });
    expect(coder.decode(["uint256", "bool", "bool"], validRes)).to.deep.equal([31337n, true, true]);

    // Caller-sensitive wallet that returns 0x1626ba7e ONLY when msg.sender == address(0):
    // CALLER (0x33) ISZERO (0x15) PUSH1 0x08 JUMPI PUSH1 0 PUSH1 0 REVERT JUMPDEST PUSH4 0x1626ba7e PUSH1 0xe0 SHL PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN
    const callerSensitiveWallet = "0x0000000000000000000000000000000000001273";
    await network.provider.send("hardhat_setCode", [
      callerSensitiveWallet,
      "0x3315600a5760006000fd5b631626ba7e60e01b60005260206000f3",
    ]);
    // Direct eth_call with default from=0x00..00 succeeds, proving the contract truly checks msg.sender == 0.
    const directRes = await ethers.provider.call({
      from: ethers.ZeroAddress,
      to: callerSensitiveWallet,
      data: "0x1626ba7e",
    });
    expect(directRes).to.equal("0x1626ba7e" + "00".repeat(28));
    // Chain-bound deployless probe calls from its ephemeral contract address -> fails closed as (31337, true, false).
    const probeRes = await ethers.provider.call({
      data:
        erc1271Probe +
        coder.encode(["address", "bytes32", "bytes"], [callerSensitiveWallet, digest, "0x1234"]).slice(2),
    });
    expect(coder.decode(["uint256", "bool", "bool"], probeRes)).to.deep.equal([31337n, true, false]);

    // ERC-6492 chain-bound probe on valid wallet vs caller-sensitive wallet
    const r6492Valid = await ethers.provider.call({
      data:
        erc6492Probe +
        coder
          .encode(
            ["address", "bytes32", "address", "bytes", "bytes"],
            [validWallet, digest, "0x0000000000000000000000000000000000001111", "0xaa", "0xbb"],
          )
          .slice(2),
    });
    expect(coder.decode(["uint256", "bool"], r6492Valid)).to.deep.equal([31337n, true]);

    const r6492CallerSensitive = await ethers.provider.call({
      data:
        erc6492Probe +
        coder
          .encode(
            ["address", "bytes32", "address", "bytes", "bytes"],
            [callerSensitiveWallet, digest, "0x0000000000000000000000000000000000001111", "0xaa", "0xbb"],
          )
          .slice(2),
    });
    expect(coder.decode(["uint256", "bool"], r6492CallerSensitive)).to.deep.equal([31337n, false]);
  });
});
