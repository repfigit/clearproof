#!/usr/bin/env python3
"""Publish a pilot sanctions root as a checkpoint, after explicit operator confirmation.

Steps:

1. Rebuild the tree from ``artifacts/pilot_sanctions_tree.json`` and reject any
   ordering, count, root or source-digest mismatch (``PilotSanctionsTree.from_artifact``).
2. Authenticate the registrar-signed ``sanctions-root`` approval against the pinned
   trust store and require it to approve exactly that root, depth and source digest,
   for ``--chain-id`` and the intended registry (``--registry-address``, default
   ``--contract``). An approval addressed to another chain or registry is refused.
3. Check the RPC chain ID, the pinned runtime-bytecode SHA-256, pause state and the
   current head at one block; skip if that exact approval is already current.
4. Print the plan. Stop for ``--dry-run``. Otherwise require the configured tenant
   publisher key and a typed ``publish`` confirmation (``SKIP_CONFIRM=1`` for scripted
   use), then send one transaction and read back.

Targets: ``registry`` (default) publishes ``PilotCurrentRegistry.publishHead`` with
``Kind.Sanctions`` -- the head ``inspect`` compares with public signal 2 -- and
``checkpoint`` publishes ``PilotRootCheckpoint.publish``. Run once per deployment.

Usage:
    uv run python scripts/publish_pilot_sanctions_head.py --approval approval.json \\
        --trust authorities.json --rpc-url $PILOT_RPC_URL --contract 0x... \\
        --chain-id 11155111 --runtime-sha256 <hex> [--target checkpoint] \\
        [--registry-address 0x...] [--dry-run]

Environment: ``PILOT_PUBLISHER_PRIVATE_KEY`` (broadcast only), ``SKIP_CONFIRM=1``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Callable

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from eth_account import Account  # noqa: E402
from hexbytes import HexBytes  # noqa: E402
from web3 import HTTPProvider, Web3  # noqa: E402
from web3.logs import DISCARD  # noqa: E402

from src.chain.pilot_checkpoint import tenant_checkpoint_hash  # noqa: E402
from src.chain.pilot_quorum import (  # noqa: E402
    PILOT_QUORUM_CHECKPOINT_ABI,
    _eth_call_at_canonical_hash,
    quorum_attestation_input,
)
from src.chain.pilot_sanctions_head import (  # noqa: E402
    CHECKPOINT_ABI,
    REGISTRY_ABI,
    SANCTIONS_KIND,
    authenticate_sanctions_root,
    checkpoint_arguments,
    registry_head_arguments,
    registry_tenant_hash,
)
from src.protocol.root_snapshot import RootAuthority, RootTrustStore, SignedRootSnapshot, root_scope_id  # noqa: E402
from src.registry.pilot_sanctions import PilotSanctionsTree  # noqa: E402

DEFAULT_ARTIFACT = os.path.join(os.path.dirname(__file__), "..", "artifacts", "pilot_sanctions_tree.json")
MAX_BLOCK_AGE = 600
MAX_CLOCK_SKEW = 300  # local dev nodes advance block time by at least 1s per block


class PublishError(RuntimeError):
    pass


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Publish a pilot sanctions root checkpoint (human-confirmed)")
    parser.add_argument("--artifact", default=DEFAULT_ARTIFACT, help="pilot_sanctions_tree.json to rebuild")
    parser.add_argument("--approval", required=True, help="Registrar-signed sanctions-root approval JSON")
    parser.add_argument("--trust", required=True, help="JSON list of pinned root authorities")
    parser.add_argument("--target", choices=("registry", "checkpoint", "quorum"), default="registry")
    parser.add_argument("--rpc-url", default=os.environ.get("PILOT_RPC_URL"))
    parser.add_argument("--contract", required=True, help="Canonical lowercase contract address")
    parser.add_argument("--chain-id", required=True, type=int)
    parser.add_argument(
        "--registry-address",
        help="Canonical lowercase registry the approval must be addressed to (default: --contract). "
        "Only differs from --contract for --target checkpoint or quorum.",
    )
    parser.add_argument("--runtime-sha256", required=True, help="Pinned SHA-256 of the approved runtime bytecode")
    parser.add_argument("--dry-run", action="store_true", help="Print the plan without sending")
    parser.add_argument(
        "--allow-pending",
        action="store_true",
        help="Exit 0 when a quorum attestation is recorded on-chain before threshold is reached",
    )
    return parser


def load_inputs(args: argparse.Namespace) -> tuple[PilotSanctionsTree, SignedRootSnapshot, RootTrustStore]:
    artifact = json.loads(Path(args.artifact).read_text())
    tree = PilotSanctionsTree.from_artifact(artifact)
    provenance = artifact.get("input") or {}
    if provenance.get("kind") == "offline" or provenance.get("sources") == {"mode": "offline"}:
        raise PublishError("Artifact was built with --offline synthetic addresses; refusing to publish")
    signed = SignedRootSnapshot.model_validate_json(Path(args.approval).read_text())
    authorities = json.loads(Path(args.trust).read_text())
    if type(authorities) is not list:
        raise PublishError("Trust file must be a JSON list of root authorities")
    return tree, signed, RootTrustStore([RootAuthority.model_validate_json(json.dumps(item)) for item in authorities])


def plan_publication(args, web3, tree, signed, trust, *, clock: Callable[[], float] = time.time) -> dict[str, Any]:
    """Read-only checks at one block; returns the transaction function and a printable plan."""
    if not re.fullmatch(r"0x[0-9a-f]{40}", args.contract) or int(args.contract, 16) == 0:
        raise PublishError("Expected a canonical nonzero lowercase contract address")
    audience = args.contract if args.registry_address is None else args.registry_address
    if not re.fullmatch(r"0x[0-9a-f]{40}", audience) or int(audience, 16) == 0:
        raise PublishError("Expected a canonical nonzero lowercase registry address")
    if args.target == "registry" and audience != args.contract:
        raise PublishError("--registry-address must equal --contract for --target registry")
    if not re.fullmatch(r"[0-9a-f]{64}", args.runtime_sha256):
        raise PublishError("Expected a pinned lowercase runtime SHA-256")
    if web3.eth.chain_id != args.chain_id:
        raise PublishError("RPC chain ID differs from --chain-id")
    block = web3.eth.get_block("latest")
    now, number = int(block["timestamp"]), block["number"]
    if not -MAX_CLOCK_SKEW <= int(clock()) - now <= MAX_BLOCK_AGE:
        raise PublishError("Latest block is stale or ahead of the local clock")
    address = Web3.to_checksum_address(args.contract)
    code = web3.eth.get_code(address, block_identifier=number)
    if not code or hashlib.sha256(bytes(code)).hexdigest() != args.runtime_sha256:
        raise PublishError("Contract runtime does not match the pinned bytecode")
    snapshot = authenticate_sanctions_root(
        signed, trust, tree, now=now, chain_id=args.chain_id, registry_address=audience
    )
    scope = bytes.fromhex(root_scope_id(snapshot))
    if args.target == "registry":
        contract = web3.eth.contract(address=address, abi=REGISTRY_ABI)
        tenant = registry_tenant_hash(snapshot.tenant_id)
        current = contract.functions.head(tenant, SANCTIONS_KIND, scope).call(block_identifier=number)
        digest, value, revision, _, _, head_epoch, enabled = current
        done = bytes(digest).hex() == snapshot.digest and value == int(snapshot.root) and enabled
        build = registry_head_arguments
        function_name = "publishHead"
    elif args.target == "checkpoint":
        contract = web3.eth.contract(address=address, abi=CHECKPOINT_ABI)
        tenant = tenant_checkpoint_hash(snapshot.tenant_id)
        current = contract.functions.head(tenant, scope).call(block_identifier=number)
        digest, _, revision, _, _, _, head_epoch = current
        done = bytes(digest).hex() == snapshot.digest and revision == snapshot.revision
        build = checkpoint_arguments
        function_name = "publish"
    else:
        contract = web3.eth.contract(address=address, abi=PILOT_QUORUM_CHECKPOINT_ABI)
        tenant = tenant_checkpoint_hash(snapshot.tenant_id)
        if contract.functions.halted(tenant).call(block_identifier=number):
            raise PublishError("Tenant quorum checkpoint is halted due to operator disagreement")
        if contract.functions.thresholds(tenant).call(block_identifier=number) == 0:
            raise PublishError("Tenant quorum is not configured on this contract")
        current = contract.functions.head(tenant, scope).call(block_identifier=number)
        digest, _, revision, _, _, _, head_epoch, _ = current
        done = bytes(digest).hex() == snapshot.digest and revision == snapshot.revision
        build = None
        function_name = "attest"
    functions = contract.functions
    if args.target == "quorum":
        publisher = "quorum-operator"
        epoch = functions.configEpochs(tenant).call(block_identifier=number)
    else:
        publisher = functions.publishers(tenant).call(block_identifier=number)
        epoch = functions.publisherEpochs(tenant).call(block_identifier=number)
        if int(publisher, 16) == 0:
            raise PublishError("Tenant publisher is disabled on this contract")
    if functions.paused().call(block_identifier=number):
        raise PublishError("Contract is paused; publication would revert")
    plan = {
        "target": args.target,
        "contract": args.contract,
        "chain_id": args.chain_id,
        "registry_address": audience,
        "approval_chain_id": snapshot.chain_id,
        "approval_registry_address": snapshot.registry_address,
        "block": number,
        "tenant_id": snapshot.tenant_id,
        "publisher": publisher.lower(),
        "root": tree.root,
        "address_count": len(tree.addresses),
        "source_digest": tree.source_digest,
        "approval_digest": snapshot.digest,
        "approval_revision": snapshot.revision,
        "current_revision": revision,
        "valid_from": snapshot.issued_at,
        "valid_until": snapshot.expires_at,
        "already_current": bool(done and head_epoch == epoch),
    }
    call = None
    if not plan["already_current"]:
        if args.target == "quorum":
            call = functions.attest(quorum_attestation_input(snapshot, expected_revision=revision))
        else:
            arguments = build(
                signed,
                trust,
                tree,
                now=now,
                expected_revision=revision,
                chain_id=args.chain_id,
                registry_address=audience,
            )
            call = getattr(functions, function_name)(*arguments)
    return {"plan": plan, "call": call, "verify": (contract, tenant, scope)}


def _verify_published(
    target,
    contract,
    tenant,
    scope,
    snapshot,
    receipt,
    *,
    operator: str | None = None,
    web3: Any = None,
) -> dict[str, Any]:
    number = receipt["blockNumber"]
    if target == "registry":
        digest, value, _, _, _, _, enabled = contract.functions.head(tenant, SANCTIONS_KIND, scope).call(
            block_identifier=number
        )
        matches = value == int(snapshot.root) and enabled
    elif target == "quorum":
        # Classify this transaction directly from its own receipt events AND read end-of-block
        # state pinned to receipt["blockHash"] via EIP-1898 (requireCanonical=True).
        halted_events = contract.events.QuorumDisagreementHalted().process_receipt(receipt, errors=DISCARD)
        if halted_events:
            raise PublishError("Quorum checkpoint entered disagreement halt during attestation")
        raw_block_hash = receipt.get("blockHash")
        if not raw_block_hash:
            raise PublishError("Quorum receipt is missing canonical blockHash")
        block_ref = {"blockHash": "0x" + bytes(HexBytes(raw_block_hash)).hex(), "requireCanonical": True}
        w3 = contract.w3 if web3 is None else web3
        (halted_now,) = _eth_call_at_canonical_hash(w3, contract, "halted", [tenant], ["bool"], block_ref)
        if halted_now:
            raise PublishError("Quorum checkpoint entered disagreement halt during attestation")
        expected_digest = bytes.fromhex(snapshot.digest)
        expected_root = int(snapshot.root)
        published_events = [
            ev
            for ev in contract.events.QuorumCheckpointPublished().process_receipt(receipt, errors=DISCARD)
            if (
                bytes(ev["args"]["tenantHash"]) == tenant
                and bytes(ev["args"]["rootScope"]) == scope
                and bytes(ev["args"]["snapshotDigest"]) == expected_digest
                and int(ev["args"]["root"]) == expected_root
                and int(ev["args"]["revision"]) == snapshot.revision
            )
        ]
        attested_events = [
            ev
            for ev in contract.events.OperatorAttested().process_receipt(receipt, errors=DISCARD)
            if (
                bytes(ev["args"]["tenantHash"]) == tenant
                and bytes(ev["args"]["rootScope"]) == scope
                and int(ev["args"]["revision"]) == snapshot.revision
                and bytes(ev["args"]["snapshotDigest"]) == expected_digest
                and int(ev["args"]["root"]) == expected_root
                and (operator is None or ev["args"]["operator"].lower() == operator.lower())
            )
        ]
        (head_tuple,) = _eth_call_at_canonical_hash(
            w3,
            contract,
            "head",
            [tenant, scope],
            ["(bytes32,uint256,uint64,uint64,uint64,uint64,uint64,uint8)"],
            block_ref,
        )
        (is_current_now,) = _eth_call_at_canonical_hash(w3, contract, "isCurrent", [tenant, scope], ["bool"], block_ref)
        digest, root, revision = bytes(head_tuple[0]), int(head_tuple[1]), int(head_tuple[2])
        head_matches = digest.hex() == snapshot.digest and root == expected_root and revision == snapshot.revision
        if published_events:
            if head_matches and is_current_now:
                return {"receipt_outcome": "published", "head_status": "current", "head_revision": revision}
            if revision > snapshot.revision and is_current_now:
                return {
                    "receipt_outcome": "published",
                    "head_status": "superseded_current",
                    "head_revision": revision,
                }
            raise PublishError("Published quorum head is not current at receipt block")
        if attested_events:
            if head_matches and is_current_now:
                return {"receipt_outcome": "attested", "head_status": "current", "head_revision": revision}
            if head_matches and not is_current_now:
                raise PublishError("Quorum head matched approval but is not current at receipt block")
            # Without QuorumCheckpointPublished for snapshot.revision, even a higher head revision
            # in the same block may be a revision jump for a different proposal; treat as pending.
            return {
                "receipt_outcome": "pending",
                "head_status": "superseded" if revision > snapshot.revision else "unchanged",
                "head_revision": revision,
            }
        raise PublishError("Quorum attestation receipt did not record publication or operator attestation")
    else:
        digest, root, revision, *_ = contract.functions.head(tenant, scope).call(block_identifier=number)
        matches = root == int(snapshot.root) and revision == snapshot.revision
    if not matches or bytes(digest).hex() != snapshot.digest:
        raise PublishError("Published head does not match the approval after inclusion")
    return {"receipt_outcome": "published", "head_status": "current", "head_revision": snapshot.revision}


def main(
    argv: list[str] | None = None,
    *,
    web3: Any = None,
    prompt: Callable[[str], str] = input,
    environ: dict[str, str] | None = None,
    clock: Callable[[], float] = lambda: time.time(),
) -> int:
    environ = os.environ if environ is None else environ
    args = _parser().parse_args(argv)
    try:
        tree, signed, trust = load_inputs(args)
        if web3 is None:
            if not args.rpc_url:
                raise PublishError("Provide --rpc-url or PILOT_RPC_URL")
            web3 = Web3(HTTPProvider(args.rpc_url, request_kwargs={"timeout": 30}))
        prepared = plan_publication(args, web3, tree, signed, trust, clock=clock)
        plan = prepared["plan"]
        print(json.dumps(plan, indent=2))
        if plan["already_current"]:
            print("On-chain sanctions head already matches this approval. Nothing to do.")
            return 0
        if args.dry_run:
            print("Dry run: nothing sent.")
            return 0
        key = environ.get("PILOT_PUBLISHER_PRIVATE_KEY")
        if not key:
            raise PublishError("PILOT_PUBLISHER_PRIVATE_KEY is required to broadcast")
        account = Account.from_key(key)
        operator_address: str | None = None
        if args.target == "quorum":
            contract, tenant, _scope = prepared["verify"]
            epoch = contract.functions.configEpochs(tenant).call(block_identifier=plan["block"])
            if not contract.functions.isOperator(tenant, epoch, account.address).call(block_identifier=plan["block"]):
                raise PublishError("Signing key is not an active quorum operator for this tenant")
            operator_address = account.address
        elif account.address.lower() != plan["publisher"]:
            raise PublishError("Signing key is not the configured tenant publisher")
        if environ.get("SKIP_CONFIRM") != "1" and prompt("Type 'publish' to broadcast: ").strip() != "publish":
            print("Aborted: nothing sent.")
            return 1
        transaction = prepared["call"].build_transaction(
            {
                "from": account.address,
                "nonce": web3.eth.get_transaction_count(account.address),
                "chainId": args.chain_id,
            }
        )
        signed_tx = account.sign_transaction(transaction)
        tx_hash = web3.eth.send_raw_transaction(signed_tx.raw_transaction)
        receipt = web3.eth.wait_for_transaction_receipt(tx_hash, timeout=180)
        if receipt["status"] != 1:
            raise PublishError("Publication transaction reverted")
        outcome = _verify_published(
            args.target, *prepared["verify"], signed.snapshot, receipt, operator=operator_address, web3=web3
        )
        if outcome["receipt_outcome"] == "pending":
            print(
                f"Recorded pending quorum attestation in block {receipt['blockNumber']} "
                f"(tx 0x{bytes(tx_hash).hex()}); quorum threshold not yet reached, "
                f"current head revision remains {outcome['head_revision']}"
            )
            return 0 if args.allow_pending else 2
        if outcome["head_status"] == "superseded_current":
            print(
                f"Published sanctions head in block {receipt['blockNumber']} (tx 0x{bytes(tx_hash).hex()}); "
                f"receipt={outcome['receipt_outcome']} revision {signed.snapshot.revision}, "
                f"current head advanced in same block to revision {outcome['head_revision']}"
            )
            return 0
        print(f"Published sanctions head in block {receipt['blockNumber']} (tx 0x{bytes(tx_hash).hex()})")
        return 0
    except (OSError, ValueError, PublishError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
