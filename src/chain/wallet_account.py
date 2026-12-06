"""Chain-side smart-account signature verification (ERC-1271 / ERC-6492) and
EIP-7702 delegation-indicator detection.

This module is deliberately **chain-side only**: it never performs local
``ecrecover``. The caller (e.g. ``src/services/wallet_ownership.py``) owns the
EOA path and uses this module for accounts that carry on-chain code or that
present an ERC-6492 counterfactual wrapper.

PUBLIC CONTRACT
---------------

``account_code(w3, address) -> str``
    ``eth_getCode`` for ``address``, normalized to a lowercase ``0x``-prefixed
    hex string (``"0x"`` when the account is an EOA or has empty code).

``delegation_indicator(code) -> dict``
    Detect the EIP-7702 delegation indicator in account code. Returns
    ``{"delegated": bool, "delegate": str | None, "indicator_malformed": bool}``.

    The strict Pectra EIP-7702 delegation designation form enforced here is::

        0xef0100 || delegate (20 bytes)

    i.e. 23 bytes total (3-byte ``0xef0100`` prefix followed by a 20-byte
    delegate address). Code that starts with ``0xef0100`` but does not match
    this exact 23-byte form is NOT a valid delegation indicator: it is reported
    with ``delegated=False`` and ``indicator_malformed=True``. Code without the
    ``0xef0100`` prefix is ordinary contract code: ``delegated=False``,
    ``indicator_malformed=False``.

    ``delegate`` is the extracted address as lowercase ``0x``-prefixed hex
    (``None`` unless ``delegated`` is True).

``is_erc6492_signature(signature) -> bool``
    Return True when ``signature`` is valid even-length ``0x``-prefixed hex
    ending with the 32-byte ERC-6492 magic suffix.

``parse_erc6492(signature) -> dict | None``
    Parse a canonical EIP-6492 counterfactual signature wrapper::

        abi.encode(address factory, bytes factoryCalldata, bytes innerSignature)
            || MAGIC_SUFFIX

    where ``MAGIC_SUFFIX`` is the 32-byte constant
    ``0x6492649264926492649264926492649264926492649264926492649264926492``.
    Returns ``None`` when the magic suffix is absent (an ordinary signature).
    Raises ``ValueError`` when the suffix is present (or appears with trailing
    bytes) and the payload is not canonical ABI encoding, has a zero factory
    address, empty factory calldata, or an empty inner signature.

``verify_signature(w3, address, digest, signature) -> (valid, method)``
    Unified verification. ``method`` is one of ``"eoa"``, ``"erc-1271"``,
    ``"erc-6492"``.

    - If ``signature`` carries the ERC-6492 magic suffix, the ERC-6492 path
      wins regardless of current account code. The wrapper is parsed strictly;
      a structurally invalid wrapper is ``(False, "erc-6492")`` (fail closed,
      not an exception). A valid wrapper is verified via a deployless
      ``eth_call`` (no ``to`` address, no ``state_override``, no caller-supplied
      runtime bytecode): the validator deploys the account via the on-chain
      ``factory.call(factoryCalldata)`` if ``address`` has no code, verifies
      that code was actually deployed at ``address``, and staticcalls
      ``address.isValidSignature(digest, innerSignature)``.
    - Otherwise the account code is read. Empty code raises
      :class:`EoaVerificationRequired` — the sentinel the caller uses to fall
      back to its own ``ecrecover`` path (method ``"eoa"``).
    - Non-empty code — including a 7702-delegated EOA, whose delegation
      indicator is treated as contract code — is validated with an ERC-1271
      style ``eth_call`` of ``isValidSignature(bytes32,bytes)`` against the
      account. When ``expected_chain_id`` is provided, verification runs inside
      a single deployless ``eth_call`` probe so ``block.chainid``, code
      presence, and ``isValidSignature`` execute atomically in one EVM frame.
      Because the probe invokes ``signer.staticcall(...)`` from its ephemeral
      creation address, caller-sensitive ERC-1271 wallets that require
      ``msg.sender == address(0)`` are explicitly unsupported on the
      chain-bound path and fail closed as ``(False, "erc-1271")``. A
      7702-delegated account never falls back to the EOA path here: if the
      delegate does not implement ERC-1271 the call reverts and the result is
      ``(False, "erc-1271")``.
    - Magic return value ``0x1626ba7e`` followed by 28 zero bytes →
      ``(True, method)``; any other return value or a revert →
      ``(False, method)``.

FAIL-CLOSED RULES
-----------------

RPC/transport failures (network errors, malformed RPC responses) are never
interpreted as a valid signature: they are wrapped in
:class:`WalletAccountRPCError` and raised. Only a genuine on-chain answer —
magic value or revert — maps to a boolean result. ``eth_call`` reverts
(including a missing ``isValidSignature`` selector) count as signature
*invalidity*, not RPC failure.
"""

from typing import Any

from eth_abi import decode as abi_decode
from eth_abi import encode as abi_encode
from eth_abi.exceptions import DecodingError
from web3.exceptions import ContractLogicError, Web3RPCError

# ERC-1271 magic return value of isValidSignature(bytes32,bytes).
ERC_1271_MAGIC_VALUE = "0x1626ba7e"
_IS_VALID_SIGNATURE_SELECTOR = bytes.fromhex("1626ba7e")

# EIP-6492 32-byte magic suffix and EIP-7702 3-byte delegation prefix.
ERC_6492_MAGIC_SUFFIX = "0x" + "6492" * 16
EIP7702_DELEGATION_PREFIX = "0xef0100"

_MAGIC_VALUE_BYTES = bytes.fromhex("1626ba7e" + "00" * 28)
_MAGIC_SUFFIX_BYTES = bytes.fromhex("6492" * 16)
_ERC6492_VALID_RETURN = (1).to_bytes(32, "big")
_DELEGATION_PREFIX_BYTES = bytes.fromhex("ef0100")

# EIP-7702 delegation designation (Pectra): 3-byte prefix (0xef0100) + 20-byte
# delegate address = 23 bytes total.
_DELEGATE_ADDR_LEN = 20
_INDICATOR_TOTAL_LEN = len(_DELEGATION_PREFIX_BYTES) + _DELEGATE_ADDR_LEN  # 23

_ADDRESS_HEX_LEN = 40
_ZERO_ADDRESS = "0x" + "00" * 20

# Apache-2.0 deployless ERC-6492 validator creation bytecode (Solidity 0.8.24,
# optimizer runs=200, evmVersion=paris, metadata.bytecodeHash=none).
# Constructor(address signer, bytes32 hash, address factory, bytes factoryCalldata, bytes innerSignature):
#   - Requires signer != 0 and innerSignature.length > 0.
#   - If signer.code.length == 0: requires factory != 0, factory.code.length > 0,
#     factoryCalldata.length > 0, calls factory.call(factoryCalldata), and
#     requires signer.code.length > 0 afterwards.
#   - Staticcalls signer.isValidSignature(hash, innerSignature) and checks the
#     32-byte return equals bytes32(bytes4(0x1626ba7e)).
#   - Returns 32-byte ABI bool (0x00..01 or 0x00..00) from constructor.
_ERC6492_DEPLOYLESS_BYTECODE = bytes.fromhex(
    "608060405234801561001057600080fd5b506040516103fd3803806103fd83398101604081"
    "905261002f916102f0565b60006001600160a01b0386161580159061004a57506000825111"
    "5b1561013457856001600160a01b03163b600003610126576001600160a01b038416158015"
    "9061008357506000846001600160a01b03163b115b8015610090575060008351115b156101"
    "21576000846001600160a01b0316846040516100af919061037f565b600060405180830381"
    "6000865af19150503d80600081146100ec576040519150601f19603f3d011682016040523d"
    "82523d6000602084013e6100f1565b606091505b5050905080801561010c57506000876001"
    "600160a01b03163b115b1561011f5761011c87878561013e565b91505b505b610134565b61"
    "013186868461013e565b90505b8060005260206000f35b6000806000856001600160a01b03"
    "16631626ba7e60e01b868660405160240161016892919061039b565b60408051601f198184"
    "030181529181526020820180516001600160e01b03166001600160e01b0319909416939093"
    "1790925290516101a6919061037f565b600060405180830381855afa9150503d8060008114"
    "6101e1576040519150601f19603f3d011682016040523d82523d6000602084013e6101e656"
    "5b606091505b50915091508180156101f9575080516020145b80156102135750630b135d3f"
    "60e11b610211826103d5565b145b9695505050505050565b80516001600160a01b03811681"
    "1461023457600080fd5b919050565b634e487b7160e01b600052604160045260246000fd5b"
    "60005b8381101561026a578181015183820152602001610252565b50506000910152565b60"
    "0082601f83011261028457600080fd5b81516001600160401b038082111561029e5761029e"
    "610239565b604051601f8301601f19908116603f011681019082821181831017156102c657"
    "6102c6610239565b816040528381528660208588010111156102df57600080fd5b61021384"
    "602083016020890161024f565b600080600080600060a0868803121561030857600080fd5b"
    "6103118661021d565b9450602086015193506103266040870161021d565b60608701519093"
    "506001600160401b038082111561034357600080fd5b61034f89838a01610273565b935060"
    "8088015191508082111561036557600080fd5b5061037288828901610273565b9150509295"
    "509295909350565b6000825161039181846020870161024f565b9190910192915050565b82"
    "815260406020820152600082518060408401526103c081606085016020870161024f565b60"
    "1f01601f1916919091016060019392505050565b805160208083015191908110156103f657"
    "6000198160200360031b1b821691505b5091905056fe"
)

# Apache-2.0 deployless chain-bound probes (Solidity 0.8.24, optimizer runs=200,
# evmVersion=paris, metadata.bytecodeHash=none). Each executes block.chainid
# inside the SAME EVM eth_call frame as target.code / isValidSignature / factory
# deploy so no RPC gateway or load balancer can split chain identity from state.
#
# ChainBoundCodeProbe(address target) -> abi.encode(uint256 chainId, bytes code)
_CHAIN_BOUND_CODE_PROBE_BYTECODE = bytes.fromhex(
    "608060405234801561001057600080fd5b5060405161010a38038061010a83398101604081"
    "905261002f91610082565b600046826001600160a01b0316803b8060200160405190810160"
    "40528181526000908060200190933c6040516020016100699291906100b2565b6040516020"
    "818303038152906040529050805160208201f35b60006020828403121561009457600080fd"
    "5b81516001600160a01b03811681146100ab57600080fd5b9392505050565b828152600060"
    "2060406020840152835180604085015260005b818110156100e75785810183015185820160"
    "60015282016100cb565b506000606082860101526060601f19601f83011685010192505050"
    "939250505056fe"
)

# ChainBoundERC1271Probe(address signer, bytes32 hash, bytes signature)
#   -> abi.encode(uint256 chainId, bool hasCode, bool valid)
_CHAIN_BOUND_ERC1271_PROBE_BYTECODE = bytes.fromhex(
    "608060405234801561001057600080fd5b5060405161030c38038061030c83398101604081"
    "905261002f916101b7565b60006001600160a01b0384161580159061005357506000846001"
    "600160a01b03163b115b90506000818015610065575060008351115b156101425760008086"
    "6001600160a01b0316631626ba7e60e01b878760405160240161009292919061028e565b60"
    "408051601f198184030181529181526020820180516001600160e01b03166001600160e01b"
    "03199094169390931790925290516100d091906102c8565b600060405180830381855afa91"
    "50503d806000811461010b576040519150601f19603f3d011682016040523d82523d600060"
    "2084013e610110565b606091505b5091509150818015610123575080516020145b80156101"
    "3d5750630b135d3f60e11b61013b826102e4565b145b925050505b60408051466020820152"
    "83151591810191909152811515606082015260009060800160405160208183030381529060"
    "40529050805160208201f35b634e487b7160e01b600052604160045260246000fd5b60005b"
    "838110156101ae578181015183820152602001610196565b50506000910152565b60008060"
    "00606084860312156101cc57600080fd5b83516001600160a01b03811681146101e3576000"
    "80fd5b6020850151604086015191945092506001600160401b038082111561020757600080"
    "fd5b818601915086601f83011261021b57600080fd5b81518181111561022d5761022d6101"
    "7d565b604051601f8201601f19908116603f01168101908382118183101715610255576102"
    "5561017d565b8160405282815289602084870101111561026e57600080fd5b61027f836020"
    "830160208801610193565b80955050505050509250925092565b8281526040602082015260"
    "0082518060408401526102b3816060850160208701610193565b601f01601f191691909101"
    "6060019392505050565b600082516102da818460208701610193565b919091019291505056"
    "5b80516020808301519190811015610305576000198160200360031b1b821691505b509190"
    "5056fe"
)

# ChainBoundERC6492Probe(address signer, bytes32 hash, address factory, bytes factoryCalldata, bytes innerSignature)
#   -> abi.encode(uint256 chainId, bool valid)
_CHAIN_BOUND_ERC6492_PROBE_BYTECODE = bytes.fromhex(
    "608060405234801561001057600080fd5b5060405161042c38038061042c83398101604081"
    "905261002f9161031f565b60006001600160a01b0386161580159061004a57506000825111"
    "5b1561013457856001600160a01b03163b600003610126576001600160a01b038416158015"
    "9061008357506000846001600160a01b03163b115b8015610090575060008351115b156101"
    "21576000846001600160a01b0316846040516100af91906103ae565b600060405180830381"
    "6000865af19150503d80600081146100ec576040519150601f19603f3d011682016040523d"
    "82523d6000602084013e6100f1565b606091505b5050905080801561010c57506000876001"
    "600160a01b03163b115b1561011f5761011c87878561016d565b91505b505b610134565b61"
    "013186868461016d565b90505b600046826040516020016101549291909182521515602082"
    "015260400190565b6040516020818303038152906040529050805160208201f35b60008060"
    "00856001600160a01b0316631626ba7e60e01b86866040516024016101979291906103ca56"
    "5b60408051601f198184030181529181526020820180516001600160e01b03166001600160"
    "e01b03199094169390931790925290516101d591906103ae565b600060405180830381855a"
    "fa9150503d8060008114610210576040519150601f19603f3d011682016040523d82523d60"
    "00602084013e610215565b606091505b5091509150818015610228575080516020145b8015"
    "6102425750630b135d3f60e11b61024082610404565b145b9695505050505050565b805160"
    "01600160a01b038116811461026357600080fd5b919050565b634e487b7160e01b60005260"
    "4160045260246000fd5b60005b83811015610299578181015183820152602001610281565b"
    "50506000910152565b600082601f8301126102b357600080fd5b81516001600160401b0380"
    "8211156102cd576102cd610268565b604051601f8301601f19908116603f01168101908282"
    "1181831017156102f5576102f5610268565b8160405283815286602085880101111561030e"
    "57600080fd5b61024284602083016020890161027e565b600080600080600060a086880312"
    "1561033757600080fd5b6103408661024c565b945060208601519350610355604087016102"
    "4c565b60608701519093506001600160401b038082111561037257600080fd5b61037e8983"
    "8a016102a2565b9350608088015191508082111561039457600080fd5b506103a188828901"
    "6102a2565b9150509295509295909350565b600082516103c081846020870161027e565b91"
    "90910192915050565b82815260406020820152600082518060408401526103ef8160608501"
    "6020870161027e565b601f01601f1916919091016060019392505050565b80516020808301"
    "519190811015610425576000198160200360031b1b821691505b5091905056fe"
)


class WalletAccountRPCError(Exception):
    """Raised when an RPC/transport failure prevents chain-side verification.

    Fail closed: callers must treat this as "verification unavailable", never
    as a valid signature.
    """


class WalletAccountChainIdError(WalletAccountRPCError):
    """Raised when the wallet RPC chain ID cannot be verified or differs from the expected chain."""


class WalletAccountChainMismatchError(WalletAccountChainIdError):
    """Raised when the configured wallet RPC reports a different ``eth_chainId``."""


class EoaVerificationRequired(Exception):
    """Sentinel raised by ``verify_signature`` for an account with empty code.

    The module performs no local ``ecrecover``; the caller catches this and
    runs its own EOA path (``method="eoa"``).
    """


def _normalize_address(address: str) -> str:
    if not isinstance(address, str):
        raise ValueError("Address must be a 0x-prefixed hex string")
    value = address.strip().lower()
    if not value.startswith("0x") or len(value) != 2 + _ADDRESS_HEX_LEN:
        raise ValueError("Address must be a 20-byte 0x-prefixed hex string")
    try:
        bytes.fromhex(value[2:])
    except ValueError:
        raise ValueError("Address must be a 20-byte 0x-prefixed hex string") from None
    return value


def _normalize_hex(value: str, label: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError(f"{label} must be a 0x-prefixed hex string")
    text = value.strip()
    if not text.startswith("0x") or len(text) % 2 != 0:
        raise ValueError(f"{label} must be a 0x-prefixed hex string of even length")
    try:
        return bytes.fromhex(text[2:])
    except ValueError:
        raise ValueError(f"{label} must be a 0x-prefixed hex string") from None


# ---------------------------------------------------------------------------
# account code + EIP-7702 delegation indicator
# ---------------------------------------------------------------------------


def _validate_expected_chain_id(expected_chain_id: int) -> None:
    if type(expected_chain_id) is not int or expected_chain_id <= 0:
        raise ValueError("Expected chain ID must be a positive integer")


def _check_chain_id_value(actual: Any, expected_chain_id: int) -> int:
    if type(actual) is not int or actual != expected_chain_id:
        raise WalletAccountChainMismatchError(
            f"Wallet ownership RPC chain_id {actual!r} does not match expected chain_id {expected_chain_id}"
        )
    return actual


async def assert_rpc_chain_id(w3: Any, expected_chain_id: int) -> int:
    """Verify ``eth_chainId`` matches ``expected_chain_id``, failing closed on mismatch or RPC error."""
    _validate_expected_chain_id(expected_chain_id)
    try:
        actual = await w3.eth.chain_id
    except Exception as exc:  # transport/RPC failure — fail closed
        raise WalletAccountChainIdError(f"eth_chainId failed: {exc}") from exc
    return _check_chain_id_value(actual, expected_chain_id)


async def _call_chain_bound_probe(
    w3: Any,
    initcode: bytes,
    expected_chain_id: int,
    output_types: list[str],
    *,
    label: str,
) -> tuple[Any, ...]:
    """Execute one deployless ``eth_call`` returning ``(block.chainid, ...)`` atomically.

    Because ``CHAINID`` and state inspection execute in the same EVM frame, an
    RPC gateway cannot split chain identity from account code or signature checks.
    Any call or decoding failure raises :class:`WalletAccountChainIdError` (never
    falling back to an EOA path); a wrong chain raises :class:`WalletAccountChainMismatchError`.
    """
    _validate_expected_chain_id(expected_chain_id)
    tx: dict = {"data": "0x" + initcode.hex()}
    try:
        raw = await w3.eth.call(tx)
    except Exception as exc:  # transport/RPC/revert failure — chain identity unverified
        raise WalletAccountChainIdError(f"Chain-bound {label} eth_call failed: {exc}") from exc
    try:
        decoded = abi_decode(output_types, bytes(raw))
    except (DecodingError, ValueError) as exc:
        raise WalletAccountChainIdError(f"Malformed chain-bound {label} response: {exc}") from exc
    _check_chain_id_value(decoded[0], expected_chain_id)
    return decoded[1:]


async def account_code(w3: Any, address: str, *, expected_chain_id: int | None = None) -> str:
    """Return the account's code as lowercase hex, atomically bound to ``expected_chain_id`` when set.

    ``"0x"`` is returned for an EOA or any account with empty code.
    Raises :class:`WalletAccountRPCError` on RPC/transport failure or chain mismatch.
    """
    normalized = _normalize_address(address)
    if expected_chain_id is not None:
        initcode = _CHAIN_BOUND_CODE_PROBE_BYTECODE + abi_encode(["address"], [normalized])
        (code_bytes,) = await _call_chain_bound_probe(
            w3, initcode, expected_chain_id, ["uint256", "bytes"], label=f"code probe for {normalized}"
        )
        return "0x" + bytes(code_bytes).hex()
    try:
        raw = await w3.eth.get_code(normalized)
    except Exception as exc:  # transport/RPC failure — fail closed
        raise WalletAccountRPCError(f"eth_getCode failed for {normalized}: {exc}") from exc
    return "0x" + bytes(raw).hex()


def delegation_indicator(code: str) -> dict:
    """Classify account code against the strict 23-byte EIP-7702 indicator form.

    See the module docstring for the exact rule and the meaning of
    ``indicator_malformed``.
    """
    result = {"delegated": False, "delegate": None, "indicator_malformed": False}
    try:
        raw = _normalize_hex(code, "code")
    except ValueError:
        # Non-hex/odd-length code cannot carry an indicator; ordinary code path.
        return result
    if not raw.startswith(_DELEGATION_PREFIX_BYTES):
        return result
    if len(raw) != _INDICATOR_TOTAL_LEN:
        result["indicator_malformed"] = True
        return result
    result["delegated"] = True
    result["delegate"] = "0x" + raw[len(_DELEGATION_PREFIX_BYTES) :].hex()
    return result


# ---------------------------------------------------------------------------
# ERC-6492 wrapper parsing
# ---------------------------------------------------------------------------


def is_erc6492_signature(signature: str) -> bool:
    """Return True if ``signature`` ends with the 32-byte EIP-6492 magic suffix."""
    try:
        raw = _normalize_hex(signature, "signature")
    except ValueError:
        return False
    return raw.endswith(_MAGIC_SUFFIX_BYTES)


def parse_erc6492(signature: str) -> dict | None:
    """Parse a canonical EIP-6492 counterfactual signature wrapper.

    Wrapper layout::

        abi.encode(address factory, bytes factoryCalldata, bytes innerSignature)
            || ERC_6492_MAGIC_SUFFIX (32 bytes)

    Returns ``None`` when the magic suffix is absent. Raises ``ValueError`` on
    any structural or canonical-encoding inconsistency when the suffix appears.
    """
    raw = _normalize_hex(signature, "signature")
    pos = raw.rfind(_MAGIC_SUFFIX_BYTES)
    if pos == -1:
        return None
    if pos != len(raw) - len(_MAGIC_SUFFIX_BYTES):
        raise ValueError("ERC-6492 wrapper has trailing junk after the magic suffix")
    body = raw[:pos]
    try:
        factory, factory_calldata, inner_signature = abi_decode(["address", "bytes", "bytes"], body)
    except (DecodingError, ValueError) as exc:
        raise ValueError("ERC-6492 wrapper ABI payload is malformed") from exc
    if abi_encode(["address", "bytes", "bytes"], [factory, factory_calldata, inner_signature]) != body:
        raise ValueError("ERC-6492 wrapper ABI payload is noncanonical")
    factory_addr = factory.lower()
    if factory_addr == _ZERO_ADDRESS:
        raise ValueError("ERC-6492 wrapper factory address cannot be zero")
    if not factory_calldata:
        raise ValueError("ERC-6492 wrapper has empty factory calldata")
    if not inner_signature:
        raise ValueError("ERC-6492 wrapper has an empty inner signature")
    return {
        "factory": factory_addr,
        "factory_calldata": "0x" + factory_calldata.hex(),
        "inner_signature": "0x" + inner_signature.hex(),
    }


# ---------------------------------------------------------------------------
# signature verification
# ---------------------------------------------------------------------------


def _encode_is_valid_signature_call(digest: bytes, signature: bytes) -> str:
    """ABI-encode ``isValidSignature(bytes32,bytes)`` call data."""
    if len(digest) != 32:
        raise ValueError("Digest must be exactly 32 bytes")
    if not signature:
        raise ValueError("Signature must be non-empty")
    head = _IS_VALID_SIGNATURE_SELECTOR + digest + (0x40).to_bytes(32, "big") + len(signature).to_bytes(32, "big")
    padding = (-len(signature)) % 32
    return (head + signature + b"\x00" * padding).hex()


def _encode_erc6492_deployless_call(
    signer: str, digest: bytes, factory: str, factory_calldata: bytes, inner_signature: bytes
) -> str:
    """Encode deployless eth_call initcode for ERC6492DeploylessValidator."""
    args = abi_encode(
        ["address", "bytes32", "address", "bytes", "bytes"],
        [signer, digest, factory, factory_calldata, inner_signature],
    )
    return "0x" + (_ERC6492_DEPLOYLESS_BYTECODE + args).hex()


def _is_magic_value(raw: bytes) -> bool:
    return raw == _MAGIC_VALUE_BYTES


async def _call_is_valid_signature(w3: Any, target: str, call_data: str) -> bool:
    """Run the ERC-1271 call; map reverts to invalid, transport errors to raise."""
    tx: dict = {"to": target, "data": "0x" + call_data}
    try:
        raw = await w3.eth.call(tx)
    except (ContractLogicError, Web3RPCError):
        # Revert (missing selector, validation failure, ...) → invalid signature.
        return False
    except Exception as exc:  # transport/RPC failure — fail closed by raising
        raise WalletAccountRPCError(f"eth_call isValidSignature failed for {target}: {exc}") from exc
    return _is_magic_value(bytes(raw))


async def _call_erc6492_validator(
    w3: Any,
    signer: str,
    digest: bytes,
    factory: str,
    factory_calldata: bytes,
    inner_signature: bytes,
    *,
    expected_chain_id: int | None = None,
) -> bool:
    """Run the deployless ERC-6492 eth_call without state_override."""
    if expected_chain_id is not None:
        initcode = _CHAIN_BOUND_ERC6492_PROBE_BYTECODE + abi_encode(
            ["address", "bytes32", "address", "bytes", "bytes"],
            [signer, digest, factory, factory_calldata, inner_signature],
        )
        (valid,) = await _call_chain_bound_probe(
            w3, initcode, expected_chain_id, ["uint256", "bool"], label=f"ERC-6492 probe for {signer}"
        )
        return bool(valid)
    tx: dict = {"data": _encode_erc6492_deployless_call(signer, digest, factory, factory_calldata, inner_signature)}
    try:
        raw = await w3.eth.call(tx)
    except (ContractLogicError, Web3RPCError):
        return False
    except Exception as exc:  # transport/RPC failure — fail closed by raising
        raise WalletAccountRPCError(f"eth_call ERC-6492 validation failed for {signer}: {exc}") from exc
    return bytes(raw) == _ERC6492_VALID_RETURN


async def verify_signature(
    w3: Any,
    address: str,
    digest: bytes,
    signature: str,
    *,
    expected_chain_id: int | None = None,
) -> tuple[bool, str]:
    """Verify ``signature`` over ``digest`` for ``address`` (see module docstring).

    Returns ``(valid, method)`` with ``method`` in ``{"eoa", "erc-1271",
    "erc-6492"}``. Raises :class:`EoaVerificationRequired` for an undeployed,
    non-wrapped account (EOA sentinel for the caller's ``ecrecover`` path) and
    :class:`WalletAccountRPCError` on RPC/transport failure or chain mismatch.

    When ``expected_chain_id`` is set, both ERC-1271 and ERC-6492 checks run
    via single-``eth_call`` deployless EVM probes so ``block.chainid`` and
    signature validation share one atomic EVM frame. Caller-sensitive ERC-1271
    wallets requiring ``msg.sender == address(0)`` are unsupported on this path
    and fail closed as ``(False, "erc-1271")``.
    """
    normalized = _normalize_address(address)
    if isinstance(digest, (bytes, bytearray)):
        digest_bytes = bytes(digest)
    else:
        raise ValueError("Digest must be bytes")
    if len(digest_bytes) != 32:
        raise ValueError("Digest must be exactly 32 bytes")
    signature_bytes = _normalize_hex(signature, "signature")

    try:
        wrapper = parse_erc6492(signature)
    except ValueError:
        return False, "erc-6492"

    if wrapper is not None:
        factory_calldata = _normalize_hex(wrapper["factory_calldata"], "factory_calldata")
        inner_sig = _normalize_hex(wrapper["inner_signature"], "inner_signature")
        valid = await _call_erc6492_validator(
            w3,
            normalized,
            digest_bytes,
            wrapper["factory"],
            factory_calldata,
            inner_sig,
            expected_chain_id=expected_chain_id,
        )
        return valid, "erc-6492"

    if expected_chain_id is not None:
        initcode = _CHAIN_BOUND_ERC1271_PROBE_BYTECODE + abi_encode(
            ["address", "bytes32", "bytes"], [normalized, digest_bytes, signature_bytes]
        )
        has_code, valid = await _call_chain_bound_probe(
            w3, initcode, expected_chain_id, ["uint256", "bool", "bool"], label=f"ERC-1271 probe for {normalized}"
        )
        if not has_code:
            raise EoaVerificationRequired(
                f"{normalized} has no account code; caller must verify via ecrecover (EOA path)"
            )
        return bool(valid), "erc-1271"

    code = await account_code(w3, normalized)
    if code == "0x":
        raise EoaVerificationRequired(f"{normalized} has no account code; caller must verify via ecrecover (EOA path)")
    call_data = _encode_is_valid_signature_call(digest_bytes, signature_bytes)
    valid = await _call_is_valid_signature(w3, normalized, call_data)
    return valid, "erc-1271"
