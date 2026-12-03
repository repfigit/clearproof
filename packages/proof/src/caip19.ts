/** Canonical EVM CAIP-19 asset validation and EIP-7528 projection helpers (parity with Python `src/protocol/transfer.py`). */

const ERC20_ASSET_RE = /^eip155:([1-9][0-9]{0,19})\/erc20:(0x[0-9a-f]{40})$/;
const NATIVE_ASSET_RE = /^eip155:([1-9][0-9]{0,19})\/slip44:60$/;
const MAX_UINT64 = (1n << 64n) - 1n;
const ZERO_ADDRESS = `0x${'0'.repeat(40)}`;

/** Canonical EIP-7528 160-bit sentinel address used when projecting native `slip44:60` EVM assets into `pilot-transfer-v3`. */
export const NATIVE_EVM_ASSET_SENTINEL = '0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee';
export const NATIVE_EVM_ASSET_SENTINEL_BIGINT = BigInt(NATIVE_EVM_ASSET_SENTINEL);

export interface ParsedCaip19Asset {
  assetId: string;
  chainId: bigint;
  kind: 'erc20' | 'native';
  contractAddress: string;
  contractBigInt: bigint;
}

/** Return true iff `assetId` is a canonical EVM CAIP-19 native gas asset (`eip155:<chain-id>/slip44:60`). */
export function isNativeEvmAsset(assetId: unknown): boolean {
  if (typeof assetId !== 'string') return false;
  const match = NATIVE_ASSET_RE.exec(assetId);
  return match !== null && BigInt(match[1]) <= MAX_UINT64;
}

/** Parse and validate a canonical lowercase EVM CAIP-19 ERC-20 or native (`slip44:60`) asset identifier. */
export function parseCaip19Asset(assetId: unknown): ParsedCaip19Asset {
  if (typeof assetId === 'string') {
    const erc20 = ERC20_ASSET_RE.exec(assetId);
    if (erc20 !== null) {
      const chainId = BigInt(erc20[1]);
      if (chainId <= MAX_UINT64 && erc20[2] !== ZERO_ADDRESS) {
        return {
          assetId,
          chainId,
          kind: 'erc20',
          contractAddress: erc20[2],
          contractBigInt: BigInt(erc20[2]),
        };
      }
    }
    const native = NATIVE_ASSET_RE.exec(assetId);
    if (native !== null) {
      const chainId = BigInt(native[1]);
      if (chainId <= MAX_UINT64) {
        return {
          assetId,
          chainId,
          kind: 'native',
          contractAddress: NATIVE_EVM_ASSET_SENTINEL,
          contractBigInt: NATIVE_EVM_ASSET_SENTINEL_BIGINT,
        };
      }
    }
  }
  throw new Error('Expected a canonical EVM ERC-20 or native (slip44:60) asset type');
}

/** Extract the positive uint64 EVM chain ID from a canonical CAIP-19 ERC-20 or native (`slip44:60`) asset ID. */
export function assetChainId(assetId: unknown): bigint {
  return parseCaip19Asset(assetId).chainId;
}

/** Extract the 160-bit contract integer (ERC-20 address or EIP-7528 sentinel for `slip44:60`). */
export function assetContractBigInt(assetId: unknown): bigint {
  return parseCaip19Asset(assetId).contractBigInt;
}
