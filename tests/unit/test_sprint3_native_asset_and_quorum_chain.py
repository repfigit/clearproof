"""Unit tests for Sprint 3: native EVM CAIP-19 (slip44:60) support & PilotQuorumCheckpoint Python reader."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from src.chain.pilot_quorum import OnChainQuorumHead, read_quorum_checkpoint
from src.protocol.transfer import (
    AssetDefinition,
    AssetRegistry,
    Transfer,
    Valuation,
    VerificationContext,
    asset_chain,
    is_native_asset,
    parse_transfer,
)
from src.prover.pilot_projection import project_transfer


def test_native_evm_caip19_asset_transfer_and_projection():
    native_eth = "eip155:11155111/slip44:60"
    erc20_usdc = "eip155:11155111/erc20:0x" + "a" * 40

    assert is_native_asset(native_eth) is True
    assert is_native_asset(erc20_usdc) is False
    assert is_native_asset(123) is False  # type: ignore[arg-type]
    assert asset_chain(native_eth) == 11155111
    assert asset_chain(erc20_usdc) == 11155111

    for bad in (
        "eip155:0/slip44:60",
        "eip155:1/slip44:0",
        "eip155:18446744073709551616/slip44:60",
        "solana:mainnet/slip44:501",
        "eip155:1/erc20:0x" + "0" * 40,
        123,
    ):
        with pytest.raises(ValueError, match="canonical EVM"):
            asset_chain(bad)  # type: ignore[arg-type]

    registry = AssetRegistry(
        [
            AssetDefinition(asset_id=native_eth, symbol="ETH", decimals=18),
            AssetDefinition(asset_id=erc20_usdc, symbol="USDC", decimals=6),
        ]
    )
    assert registry.parse_amount(native_eth, "1.5") == "1500000000000000000"

    # 1.5 ETH at $2000.00/ETH -> numerator=200000 cents / 10^18 wei = 1 / 5000000000000
    transfer_data = {
        "schema_version": "clearproof-transfer-v1",
        "tenant_id": "vasp-a",
        "transfer_id": "eth-tx-1",
        "nonce": "1" * 64,
        "originator": {"kind": "vasp", "vasp_did": "did:web:a.example", "wallet": "0x" + "1" * 40},
        "beneficiary": {"kind": "vasp", "vasp_did": "did:web:b.example", "wallet": "0x" + "2" * 40},
        "asset_id": native_eth,
        "asset_registry_digest": registry.digest,
        "amount_base_units": "1500000000000000000",
        "usd_cents": "300000",
        "valuation": {
            "schema_version": "clearproof-valuation-v1",
            "asset_id": native_eth,
            "currency": "USD",
            "numerator": "1",
            "denominator": "5000000000000",
            "observed_at": 1000,
            "expires_at": 2000,
            "source_id": "eth-feed",
            "source_evidence_digest": "2" * 64,
        },
        "jurisdiction": "US",
        "policy_digest": "3" * 64,
        "created_at": 1000,
        "expires_at": 1300,
    }
    transfer = parse_transfer(transfer_data, registry)
    assert isinstance(transfer, Transfer)
    ctx = VerificationContext(
        schema_version="clearproof-verification-context-v1",
        tenant_id="vasp-a",
        transfer_digest=transfer.digest,
        policy_digest="3" * 64,
        deployment_chain_id="11155111",
        deployment_address="0x" + "9" * 40,
        artifact_manifest_digest="8" * 64,
        proof_profile="pilot-transfer-v3",
        sanctions_snapshot_digest="4" * 64,
        issuer_snapshot_digest="5" * 64,
        issuance_snapshot_digest="6" * 64,
        revocation_snapshot_digest="7" * 64,
        evaluated_at=1050,
        max_transfer_age_seconds=300,
    )
    ctx.check_transfer(transfer)
    projected = project_transfer(
        transfer,
        ctx,
        registry,
        ("100000", "300000", "1000000"),
    )
    assert projected.fields[12] == 11155111
    assert projected.fields[13] == 0xEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE
    assert transfer.originator.wallet == "0x" + "1" * 40
    assert Valuation.model_validate(transfer_data["valuation"]).asset_id == native_eth


def test_read_quorum_checkpoint_reader():
    w3 = MagicMock()
    contract = MagicMock()
    w3.eth.contract.return_value = contract
    from eth_abi import encode as abi_encode

    snap_bytes = bytes.fromhex("ab" * 32)
    block_hash = bytes.fromhex("ef" * 32)
    w3.eth.get_block.return_value = {"number": 42, "hash": block_hash}
    contract.address = "0x" + "1" * 40
    contract.encode_abi.return_value = "0x1234"
    w3.manager.request_blocking.side_effect = [
        "0x"
        + abi_encode(
            ["(bytes32,uint256,uint64,uint64,uint64,uint64,uint64,uint8)"],
            [(snap_bytes, 123456, 3, 1000, 2000, 1005, 2, 2)],
        ).hex(),
        "0x" + abi_encode(["bool"], [True]).hex(),
        "0x" + abi_encode(["bool"], [False]).hex(),
    ]

    head = read_quorum_checkpoint(
        w3,
        "0x" + "1" * 40,
        tenant_id="vasp-a",
        root_scope_id="cd" * 32,
    )
    assert head == OnChainQuorumHead(
        snapshot_digest="ab" * 32,
        root="123456",
        revision=3,
        valid_from=1000,
        valid_until=2000,
        published_at=1005,
        config_epoch=2,
        attestation_count=2,
        is_current=True,
        halted=False,
    )
    with pytest.raises(ValueError, match="32-byte hex"):
        read_quorum_checkpoint(w3, "0x" + "1" * 40, tenant_id="vasp-a", root_scope_id="abcd")
