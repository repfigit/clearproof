"""Web3 reader helpers for on-chain PilotQuorumCheckpoint N-of-M root heads and halt status."""

from __future__ import annotations

from dataclasses import dataclass

from web3 import Web3

from src.chain.pilot_checkpoint import tenant_checkpoint_hash

PILOT_QUORUM_CHECKPOINT_ABI = [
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
]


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


def read_quorum_checkpoint(
    w3: Web3,
    contract_address: str,
    *,
    tenant_id: str,
    root_scope_id: str,
) -> OnChainQuorumHead:
    """Read current N-of-M quorum root checkpoint and disagreement-halt status from EVM."""
    checksum = Web3.to_checksum_address(contract_address)
    contract = w3.eth.contract(address=checksum, abi=PILOT_QUORUM_CHECKPOINT_ABI)
    t_hash = tenant_checkpoint_hash(tenant_id)
    s_hash = bytes.fromhex(root_scope_id)
    if len(s_hash) != 32:
        raise ValueError("root_scope_id must be a 32-byte hex digest")
    raw = contract.functions.head(t_hash, s_hash).call()
    current = bool(contract.functions.isCurrent(t_hash, s_hash).call())
    is_halted = bool(contract.functions.halted(t_hash).call())
    return OnChainQuorumHead(
        snapshot_digest=bytes(raw[0]).hex(),
        root=str(int(raw[1])),
        revision=int(raw[2]),
        valid_from=int(raw[3]),
        valid_until=int(raw[4]),
        published_at=int(raw[5]),
        config_epoch=int(raw[6]),
        attestation_count=int(raw[7]),
        is_current=current,
        halted=is_halted,
    )
