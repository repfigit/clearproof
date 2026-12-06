"""Unit tests for Cycle 2 Sprint 2:
- `src/chain/pilot_quorum.py` attestation input & unsigned tx builder
- `scripts/publish_pilot_sanctions_head.py --target quorum` planning, operator verification, and broadcast checks.
"""

from __future__ import annotations

import hashlib
import json
from unittest.mock import MagicMock

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from eth_account import Account

from scripts import publish_pilot_sanctions_head as pub
from src.chain.pilot_quorum import build_quorum_attestation_tx, quorum_attestation_input
from src.protocol.root_snapshot import RootAuthority, RootSnapshot, SignedRootSnapshot, root_key_id
from src.registry.pilot_sanctions import PilotSanctionsTree


def _fixture_snapshot(tmp_path):
    now = 1_700_000_000
    tree = PilotSanctionsTree(["0x" + "a" * 40, "0x" + "b" * 40])
    art_path = tmp_path / "sanctions.json"
    art_path.write_text(json.dumps(tree.artifact()), encoding="utf-8")

    key = Ed25519PrivateKey.from_private_bytes(b"\x11" * 32)
    pub_hex = key.public_key().public_bytes_raw().hex()
    contract_addr = "0x" + "9" * 40
    auth = RootAuthority(
        public_key=pub_hex,
        tenant_id="vasp-a",
        chain_id=11155111,
        registry_address=contract_addr,
        kinds=("sanctions-root",),
        not_before=now - 1000,
        not_after=now + 10_000,
    )
    snap = RootSnapshot(
        tenant_id="vasp-a",
        chain_id=11155111,
        registry_address=contract_addr,
        kind="sanctions-root",
        root=tree.root,
        tree_depth=20,
        source_digest=tree.source_digest,
        revision=1,
        previous_digest=None,
        issued_at=now - 30,
        expires_at=now + 3600,
        key_id=root_key_id(bytes.fromhex(pub_hex)),
    )
    signed = SignedRootSnapshot(snapshot=snap, signature=key.sign(snap.signing_bytes()).hex())
    approval_path = tmp_path / "approval.json"
    approval_path.write_text(signed.model_dump_json(), encoding="utf-8")
    trust_path = tmp_path / "trust.json"
    trust_path.write_text(json.dumps([auth.model_dump(mode="json")]), encoding="utf-8")
    return now, tree, snap, signed, contract_addr, art_path, approval_path, trust_path


def test_quorum_attestation_input_and_tx_builder(tmp_path):
    _now, _tree, snap, _signed, contract_addr, *_ = _fixture_snapshot(tmp_path)
    tup = quorum_attestation_input(snap, expected_revision=0)
    assert len(tup) == 8
    assert tup[3] == int(snap.root)
    assert tup[4] == 0 and tup[5] == 1

    with pytest.raises(ValueError, match="expected_revision"):
        quorum_attestation_input(snap, expected_revision=-1)

    w3 = MagicMock()
    w3.eth.chain_id = 11155111
    w3.eth.get_transaction_count.return_value = 7
    contract = MagicMock()
    w3.eth.contract.return_value = contract
    contract.functions.attest.return_value.build_transaction.return_value = {"nonce": 7, "chainId": 11155111}

    tx = build_quorum_attestation_tx(
        w3,
        contract_addr,
        snap,
        expected_revision=0,
        sender_address="0x" + "2" * 40,
    )
    assert tx == {"nonce": 7, "chainId": 11155111}
    contract.functions.attest.assert_called_once_with(tup)

    with pytest.raises(ValueError, match="nonzero"):
        build_quorum_attestation_tx(
            w3,
            "0x" + "0" * 40,
            snap,
            expected_revision=0,
            sender_address="0x" + "2" * 40,
        )


def test_publish_pilot_sanctions_head_quorum_target(tmp_path):
    now, _tree, snap, _signed, contract_addr, art_path, approval_path, trust_path = _fixture_snapshot(tmp_path)
    runtime_code = b"\x60\x01\x60\x00\xf3"
    runtime_sha = hashlib.sha256(runtime_code).hexdigest()
    acct = Account.from_key("0x" + "33" * 32)

    from eth_abi import encode as abi_encode

    from src.chain.pilot_checkpoint import tenant_checkpoint_hash
    from src.protocol.root_snapshot import root_scope_id

    t_hash = tenant_checkpoint_hash(snap.tenant_id)
    s_hash = bytes.fromhex(root_scope_id(snap))

    def make_web3(*, halted=False, threshold=2, head_rev=0, head_digest=b"\x00" * 32, is_op=True, post_halted=False):
        w3 = MagicMock()
        w3.eth.chain_id = 11155111
        w3.eth.get_block.return_value = {"timestamp": now, "number": 42}
        w3.eth.get_code.return_value = runtime_code
        w3.eth.get_transaction_count.return_value = 1
        w3.eth.send_raw_transaction.return_value = b"\xaa" * 32
        w3.eth.wait_for_transaction_receipt.return_value = {
            "status": 1,
            "blockNumber": 43,
            "blockHash": "0x" + "ef" * 32,
            "logs": [],
        }

        contract = MagicMock()
        contract.address = contract_addr
        contract.w3 = w3
        contract.functions.halted.return_value.call.return_value = halted
        contract.functions.thresholds.return_value.call.return_value = threshold
        pre_head = (
            head_digest,
            int(snap.root) if head_rev else 0,
            head_rev,
            snap.issued_at,
            snap.expires_at,
            now,
            1,
            2 if head_rev else 0,
        )
        post_head = (
            bytes.fromhex(snap.digest),
            int(snap.root),
            snap.revision,
            snap.issued_at,
            snap.expires_at,
            now,
            1,
            2,
        )
        contract.functions.head.return_value.call.return_value = pre_head
        contract.encode_abi.return_value = "0x1234"
        w3.manager.request_blocking.side_effect = [
            "0x" + abi_encode(["bool"], [post_halted]).hex(),
            "0x" + abi_encode(["(bytes32,uint256,uint64,uint64,uint64,uint64,uint64,uint8)"], [post_head]).hex(),
            "0x" + abi_encode(["bool"], [True]).hex(),
        ]
        contract.events.QuorumDisagreementHalted.return_value.process_receipt.return_value = []
        contract.events.QuorumCheckpointPublished.return_value.process_receipt.return_value = [
            {
                "args": {
                    "tenantHash": t_hash,
                    "rootScope": s_hash,
                    "snapshotDigest": bytes.fromhex(snap.digest),
                    "root": int(snap.root),
                    "revision": snap.revision,
                }
            }
        ]
        contract.events.OperatorAttested.return_value.process_receipt.return_value = []
        contract.functions.configEpochs.return_value.call.return_value = 1
        contract.functions.paused.return_value.call.return_value = False
        contract.functions.isOperator.return_value.call.return_value = is_op
        contract.functions.attest.return_value.build_transaction.return_value = {
            "to": contract_addr,
            "data": "0x1234",
            "nonce": 1,
            "gas": 100000,
            "gasPrice": 1,
            "chainId": 11155111,
        }
        w3.eth.contract.return_value = contract
        return w3

    base_argv = [
        "--artifact",
        str(art_path),
        "--approval",
        str(approval_path),
        "--trust",
        str(trust_path),
        "--target",
        "quorum",
        "--contract",
        contract_addr,
        "--chain-id",
        "11155111",
        "--runtime-sha256",
        runtime_sha,
    ]

    # Dry run succeeds
    rc = pub.main([*base_argv, "--dry-run"], web3=make_web3(), clock=lambda: now)
    assert rc == 0

    # Broadcast succeeds for active quorum operator
    env = {"PILOT_PUBLISHER_PRIVATE_KEY": acct.key.hex(), "SKIP_CONFIRM": "1"}
    rc = pub.main(base_argv, web3=make_web3(), environ=env, clock=lambda: now)
    assert rc == 0

    # Non-operator signing key rejected
    rc = pub.main(base_argv, web3=make_web3(is_op=False), environ=env, clock=lambda: now)
    assert rc == 1

    # Disagreement halt before planning rejected
    rc = pub.main(base_argv, web3=make_web3(halted=True), environ=env, clock=lambda: now)
    assert rc == 1

    # Unconfigured quorum (threshold == 0) rejected
    rc = pub.main(base_argv, web3=make_web3(threshold=0), environ=env, clock=lambda: now)
    assert rc == 1

    # Disagreement halt triggered during attestation fails verification
    rc = pub.main(base_argv, web3=make_web3(post_halted=True), environ=env, clock=lambda: now)
    assert rc == 1
