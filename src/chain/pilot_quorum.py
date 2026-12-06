"""Web3 reader helpers for on-chain PilotQuorumCheckpoint N-of-M root heads and halt status."""

from __future__ import annotations

from dataclasses import dataclass

from eth_abi import decode as abi_decode
from eth_abi import encode as abi_encode
from hexbytes import HexBytes
from web3 import Web3

from src.chain.pilot_checkpoint import tenant_checkpoint_hash
from src.protocol.root_snapshot import RootSnapshot, root_scope_id

PILOT_QUORUM_CHECKPOINT_ABI = [
    {
        "inputs": [
            {
                "components": [
                    {"internalType": "bytes32", "name": "tenantHash", "type": "bytes32"},
                    {"internalType": "bytes32", "name": "rootScope", "type": "bytes32"},
                    {"internalType": "bytes32", "name": "snapshotDigest", "type": "bytes32"},
                    {"internalType": "uint256", "name": "root", "type": "uint256"},
                    {"internalType": "uint64", "name": "expectedRevision", "type": "uint64"},
                    {"internalType": "uint64", "name": "approvalRevision", "type": "uint64"},
                    {"internalType": "uint64", "name": "validFrom", "type": "uint64"},
                    {"internalType": "uint64", "name": "validUntil", "type": "uint64"},
                ],
                "internalType": "struct PilotQuorumCheckpoint.AttestationInput",
                "name": "input",
                "type": "tuple",
            }
        ],
        "name": "attest",
        "outputs": [],
        "stateMutability": "nonpayable",
        "type": "function",
    },
    {
        "inputs": [{"internalType": "bytes32", "name": "tenantHash", "type": "bytes32"}],
        "name": "configEpochs",
        "outputs": [{"internalType": "uint64", "name": "", "type": "uint64"}],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [{"internalType": "bytes32", "name": "tenantHash", "type": "bytes32"}],
        "name": "thresholds",
        "outputs": [{"internalType": "uint8", "name": "", "type": "uint8"}],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [
            {"internalType": "bytes32", "name": "tenantHash", "type": "bytes32"},
            {"internalType": "uint64", "name": "epoch", "type": "uint64"},
            {"internalType": "address", "name": "operator", "type": "address"},
        ],
        "name": "isOperator",
        "outputs": [{"internalType": "bool", "name": "", "type": "bool"}],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [],
        "name": "paused",
        "outputs": [{"internalType": "bool", "name": "", "type": "bool"}],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [
            {"internalType": "bytes32", "name": "tenantHash", "type": "bytes32"},
            {"internalType": "bytes32", "name": "rootScope", "type": "bytes32"},
        ],
        "name": "head",
        "outputs": [
            {
                "components": [
                    {"internalType": "bytes32", "name": "snapshotDigest", "type": "bytes32"},
                    {"internalType": "uint256", "name": "root", "type": "uint256"},
                    {"internalType": "uint64", "name": "revision", "type": "uint64"},
                    {"internalType": "uint64", "name": "validFrom", "type": "uint64"},
                    {"internalType": "uint64", "name": "validUntil", "type": "uint64"},
                    {"internalType": "uint64", "name": "publishedAt", "type": "uint64"},
                    {"internalType": "uint64", "name": "configEpoch", "type": "uint64"},
                    {"internalType": "uint8", "name": "attestationCount", "type": "uint8"},
                ],
                "internalType": "struct PilotQuorumCheckpoint.Checkpoint",
                "name": "",
                "type": "tuple",
            }
        ],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [
            {"internalType": "bytes32", "name": "tenantHash", "type": "bytes32"},
            {"internalType": "bytes32", "name": "rootScope", "type": "bytes32"},
        ],
        "name": "isCurrent",
        "outputs": [{"internalType": "bool", "name": "", "type": "bool"}],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [{"internalType": "bytes32", "name": "tenantHash", "type": "bytes32"}],
        "name": "halted",
        "outputs": [{"internalType": "bool", "name": "", "type": "bool"}],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "inputs": [
            {"internalType": "bytes32", "name": "proposalKey", "type": "bytes32"},
            {"internalType": "address", "name": "operator", "type": "address"},
        ],
        "name": "hasAttested",
        "outputs": [{"internalType": "bool", "name": "", "type": "bool"}],
        "stateMutability": "view",
        "type": "function",
    },
    {
        "anonymous": False,
        "inputs": [
            {"indexed": True, "internalType": "bytes32", "name": "tenantHash", "type": "bytes32"},
            {"indexed": True, "internalType": "bytes32", "name": "rootScope", "type": "bytes32"},
            {"indexed": True, "internalType": "uint64", "name": "revision", "type": "uint64"},
            {"indexed": False, "internalType": "address", "name": "operator", "type": "address"},
            {"indexed": False, "internalType": "bytes32", "name": "snapshotDigest", "type": "bytes32"},
            {"indexed": False, "internalType": "uint256", "name": "root", "type": "uint256"},
            {"indexed": False, "internalType": "uint8", "name": "count", "type": "uint8"},
        ],
        "name": "OperatorAttested",
        "type": "event",
    },
    {
        "anonymous": False,
        "inputs": [
            {"indexed": True, "internalType": "bytes32", "name": "tenantHash", "type": "bytes32"},
            {"indexed": True, "internalType": "bytes32", "name": "rootScope", "type": "bytes32"},
            {"indexed": True, "internalType": "bytes32", "name": "snapshotDigest", "type": "bytes32"},
            {"indexed": False, "internalType": "uint256", "name": "root", "type": "uint256"},
            {"indexed": False, "internalType": "uint64", "name": "revision", "type": "uint64"},
            {"indexed": False, "internalType": "uint64", "name": "validFrom", "type": "uint64"},
            {"indexed": False, "internalType": "uint64", "name": "validUntil", "type": "uint64"},
            {"indexed": False, "internalType": "uint64", "name": "configEpoch", "type": "uint64"},
            {"indexed": False, "internalType": "uint8", "name": "attestationCount", "type": "uint8"},
        ],
        "name": "QuorumCheckpointPublished",
        "type": "event",
    },
    {
        "anonymous": False,
        "inputs": [
            {"indexed": True, "internalType": "bytes32", "name": "tenantHash", "type": "bytes32"},
            {"indexed": True, "internalType": "bytes32", "name": "rootScope", "type": "bytes32"},
            {"indexed": True, "internalType": "uint64", "name": "revision", "type": "uint64"},
            {"indexed": False, "internalType": "uint256", "name": "expectedRoot", "type": "uint256"},
            {"indexed": False, "internalType": "uint256", "name": "conflictingRoot", "type": "uint256"},
            {"indexed": False, "internalType": "address", "name": "reportingOperator", "type": "address"},
        ],
        "name": "QuorumDisagreementHalted",
        "type": "event",
    },
]


def quorum_proposal_key(
    tenant_hash: bytes,
    root_scope: bytes,
    *,
    config_epoch: int,
    expected_revision: int,
    approval_revision: int,
) -> bytes:
    """Compute ``PilotQuorumCheckpoint`` pending proposal key for ``hasAttested(key, operator)``."""
    return bytes(
        Web3.keccak(
            abi_encode(
                ["bytes32", "bytes32", "uint64", "uint64", "uint64"],
                [tenant_hash, root_scope, config_epoch, expected_revision, approval_revision],
            )
        )
    )


@dataclass(frozen=True)
class OnChainQuorumHead:
    snapshot_digest: str
    root: str
    revision: int
    valid_from: int
    valid_until: int
    published_at: int
    config_epoch: int
    attestation_count: int
    is_current: bool
    halted: bool


def _eth_call_at_canonical_hash(
    w3: Web3,
    contract,
    fn_name: str,
    args: list,
    output_types: list[str],
    block_ref: dict[str, object],
):
    calldata = contract.encode_abi(fn_name, args=args)
    raw = w3.manager.request_blocking("eth_call", [{"to": contract.address, "data": calldata}, block_ref])
    return abi_decode(output_types, bytes(HexBytes(raw)))


def read_quorum_checkpoint(
    w3: Web3,
    contract_address: str,
    *,
    tenant_id: str,
    root_scope_id: str,
    block_identifier: int | str = "latest",
) -> OnChainQuorumHead:
    """Read current N-of-M quorum root checkpoint and halt status bound to one canonical block hash (EIP-1898)."""
    checksum = Web3.to_checksum_address(contract_address)
    contract = w3.eth.contract(address=checksum, abi=PILOT_QUORUM_CHECKPOINT_ABI)
    t_hash = tenant_checkpoint_hash(tenant_id)
    s_hash = bytes.fromhex(root_scope_id)
    if len(s_hash) != 32:
        raise ValueError("root_scope_id must be a 32-byte hex digest")
    block = w3.eth.get_block(block_identifier)
    pin = block["number"]
    block_hash = bytes(block["hash"])
    block_ref = {"blockHash": "0x" + block_hash.hex(), "requireCanonical": True}
    (raw,) = _eth_call_at_canonical_hash(
        w3,
        contract,
        "head",
        [t_hash, s_hash],
        ["(bytes32,uint256,uint64,uint64,uint64,uint64,uint64,uint8)"],
        block_ref,
    )
    (current,) = _eth_call_at_canonical_hash(w3, contract, "isCurrent", [t_hash, s_hash], ["bool"], block_ref)
    (is_halted,) = _eth_call_at_canonical_hash(w3, contract, "halted", [t_hash], ["bool"], block_ref)
    confirmed = w3.eth.get_block(pin)
    if bytes(confirmed["hash"]) != block_hash:
        raise ValueError("Quorum checkpoint block changed during read")
    return OnChainQuorumHead(
        snapshot_digest=bytes(raw[0]).hex(),
        root=str(int(raw[1])),
        revision=int(raw[2]),
        valid_from=int(raw[3]),
        valid_until=int(raw[4]),
        published_at=int(raw[5]),
        config_epoch=int(raw[6]),
        attestation_count=int(raw[7]),
        is_current=bool(current),
        halted=bool(is_halted),
    )


def quorum_attestation_input(snapshot: RootSnapshot, *, expected_revision: int) -> tuple:
    """Build the 8-field `PilotQuorumCheckpoint.AttestationInput` tuple for an operator `attest()` call."""
    snapshot = RootSnapshot.model_validate(snapshot)
    if type(expected_revision) is not int or not 0 <= expected_revision < 2**53:
        raise ValueError("Invalid expected_revision")
    return (
        tenant_checkpoint_hash(snapshot.tenant_id),
        bytes.fromhex(root_scope_id(snapshot)),
        bytes.fromhex(snapshot.digest),
        int(snapshot.root),
        expected_revision,
        snapshot.revision,
        snapshot.issued_at,
        snapshot.expires_at,
    )


def build_quorum_attestation_tx(
    w3: Web3,
    contract_address: str,
    snapshot: RootSnapshot,
    *,
    expected_revision: int,
    sender_address: str,
    chain_id: int | None = None,
) -> dict:
    """Build an unsigned EVM transaction calling `PilotQuorumCheckpoint.attest(AttestationInput)`."""
    checksum_contract = Web3.to_checksum_address(contract_address)
    checksum_sender = Web3.to_checksum_address(sender_address)
    if int(checksum_contract, 16) == 0 or int(checksum_sender, 16) == 0:
        raise ValueError("Contract and sender addresses must be nonzero")
    contract = w3.eth.contract(address=checksum_contract, abi=PILOT_QUORUM_CHECKPOINT_ABI)
    attest_input = quorum_attestation_input(snapshot, expected_revision=expected_revision)
    return contract.functions.attest(attest_input).build_transaction(
        {
            "from": checksum_sender,
            "nonce": w3.eth.get_transaction_count(checksum_sender),
            "chainId": int(w3.eth.chain_id if chain_id is None else chain_id),
        }
    )
