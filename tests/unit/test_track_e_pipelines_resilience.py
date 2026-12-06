"""Unit regression tests for Track E peer-audit findings (W2-#6, W2-#8, W2-#9, W2-#10, W2-#13, W2-#14)."""

from __future__ import annotations

import hashlib
import hmac
import json

import httpx
import pytest
from eth_abi import encode
from eth_account import Account
from web3 import Web3
from web3.providers.base import BaseProvider

from scripts import build_sanctions_tree as sanctions_builder
from scripts import publish_pilot_sanctions_head as publish_cli
from src.adapters.custody_webhook import CustodyWebhookBinding, CustodyWebhookVerifier
from src.adapters.fireblocks import FireblocksError, FireblocksVerifier
from src.chain.pilot_quorum import quorum_proposal_key, read_quorum_checkpoint
from src.reconciliation.events import TransferEvent, TransferScope, reconcile
from src.storage.key_provider import (
    KeyProviderError,
    KeyProviderUnavailableError,
    LocalKeyringProvider,
    VaultTransitKeyProvider,
    WrappedDek,
)
from src.storage.keyring import KeyRing, KeyVersion
from src.storage.pilot_cipher import RecordCipher, RecordIntegrityError
from tests.unit.test_fireblocks import FIXTURE as FIREBLOCKS_FIXTURE
from tests.unit.test_fireblocks import NOW as FIREBLOCKS_NOW
from tests.unit.test_fireblocks import sign as sign_fireblocks
from tests.unit.test_pilot_sanctions_head import sanctions_case
from tests.unit.test_publish_pilot_sanctions_head_script import CODE, CONTRACT, selector

# ---------------------------------------------------------------------------
# W2-#6: Transient KMS availability vs permanent integrity errors
# ---------------------------------------------------------------------------


def test_w2_6_vault_transient_vs_permanent_and_cipher_propagation():
    # 503, 429, and transport error raise KeyProviderUnavailableError; 400 raises base KeyProviderError
    for status in (429, 500, 503):
        vp = VaultTransitKeyProvider(
            base_url="https://vault.example",
            token="tok",
            key_name="k1",
            transport=httpx.MockTransport(lambda _req, s=status: httpx.Response(s, json={"errors": ["busy"]})),
        )
        with pytest.raises(KeyProviderUnavailableError):
            vp.wrap_dek(b"\x01" * 32, aad=b"aad")

    vp_net = VaultTransitKeyProvider(
        base_url="https://vault.example",
        token="tok",
        key_name="k1",
        transport=httpx.MockTransport(lambda _req: (_ for _ in ()).throw(httpx.ConnectError("down"))),
    )
    with pytest.raises(KeyProviderUnavailableError):
        vp_net.wrap_dek(b"\x01" * 32, aad=b"aad")

    vp_400 = VaultTransitKeyProvider(
        base_url="https://vault.example",
        token="tok",
        key_name="k1",
        transport=httpx.MockTransport(lambda _req: httpx.Response(400, json={"errors": ["bad ciphertext"]})),
    )
    with pytest.raises(KeyProviderError) as exc_400:
        vp_400.wrap_dek(b"\x01" * 32, aad=b"aad")
    assert type(exc_400.value) is KeyProviderError

    # RecordCipher.open propagates KeyProviderUnavailableError without collapsing to RecordIntegrityError
    ring = KeyRing(KeyVersion("v1", bytes([7]) * 32, activated_at=1000))
    local_kp = LocalKeyringProvider(ring)
    sealed = RecordCipher(ring, key_provider=local_kp).seal("t1", "proof-job-request", "job-1", 1, {"ok": True})

    class _OutageProvider(LocalKeyringProvider):
        def unwrap_dek(self, wrapped: WrappedDek, *, aad: bytes) -> bytes:
            raise KeyProviderUnavailableError("vault unreachable")

    outage_cipher = RecordCipher(ring, key_provider=_OutageProvider(ring))
    with pytest.raises(KeyProviderUnavailableError, match="vault unreachable"):
        outage_cipher.open("t1", "proof-job-request", "job-1", {**sealed, "revision": 1})

    class _BadKeyProvider(LocalKeyringProvider):
        def unwrap_dek(self, wrapped: WrappedDek, *, aad: bytes) -> bytes:
            raise KeyProviderError("invalid ciphertext")

    bad_cipher = RecordCipher(ring, key_provider=_BadKeyProvider(ring))
    with pytest.raises(RecordIntegrityError):
        bad_cipher.open("t1", "proof-job-request", "job-1", {**sealed, "revision": 1})


# ---------------------------------------------------------------------------
# W2-#9 & W2-#14: Quorum sanctions publication verification & pinned block reads
# ---------------------------------------------------------------------------


def test_w2_9_and_w2_14_quorum_publish_pending_vs_finalized_and_pinned_read(tmp_path, capsys):
    tree, signed, trust = sanctions_case()
    account = Account.create()
    (tmp_path / "tree.json").write_text(json.dumps(tree.artifact()))
    (tmp_path / "approval.json").write_text(signed.model_dump_json())
    (tmp_path / "trust.json").write_text(json.dumps([a.model_dump(mode="json") for a in trust._authorities]))

    QUORUM_HEAD = selector("head(bytes32,bytes32)")
    IS_CURRENT = selector("isCurrent(bytes32,bytes32)")
    HALTED = selector("halted(bytes32)")
    THRESHOLDS = selector("thresholds(bytes32)")
    CONFIG_EPOCHS = selector("configEpochs(bytes32)")
    IS_OPERATOR = selector("isOperator(bytes32,uint64,address)")
    PAUSED = selector("paused()")
    HAS_ATTESTED = selector("hasAttested(bytes32,address)")

    class _QuorumProvider(BaseProvider):
        def __init__(self, mode: str):
            super().__init__()
            self.mode = mode
            self.block_hash_calls = 0
            self.call_blocks: list[str] = []
            self.reorg = False
            self.head = [bytes(32), 0, 0, 0, 0, 0, 0, 0]
            self.is_halted = False
            self.attested = False

        def make_request(self, method, params):
            if method == "eth_chainId":
                res = hex(31337)
            elif method == "eth_getBlockByNumber":
                self.block_hash_calls += 1
                bh = "0x" + ("bb" * 32 if (self.reorg and self.block_hash_calls >= 2) else "ab" * 32)
                res = {"number": "0x7", "timestamp": hex(150), "hash": bh, "baseFeePerGas": "0x1"}
            elif method == "eth_getCode":
                res = "0x" + CODE.hex()
            elif method == "eth_call":
                self.call_blocks.append(params[1])
                data = params[0]["data"]
                if data.startswith(QUORUM_HEAD):
                    res = (
                        "0x" + encode(["(bytes32,uint256,uint64,uint64,uint64,uint64,uint64,uint8)"], [self.head]).hex()
                    )
                elif data.startswith(IS_CURRENT):
                    res = "0x" + encode(["bool"], [True]).hex()
                elif data.startswith(HALTED):
                    res = "0x" + encode(["bool"], [self.is_halted]).hex()
                elif data.startswith(THRESHOLDS):
                    res = "0x" + encode(["uint8"], [2]).hex()
                elif data.startswith(CONFIG_EPOCHS):
                    res = "0x" + encode(["uint64"], [1]).hex()
                elif data.startswith(IS_OPERATOR):
                    res = "0x" + encode(["bool"], [True]).hex()
                elif data.startswith(PAUSED):
                    res = "0x" + encode(["bool"], [False]).hex()
                elif data.startswith(HAS_ATTESTED):
                    res = "0x" + encode(["bool"], [self.attested]).hex()
                else:  # pragma: no cover
                    raise AssertionError(f"Unexpected call {data[:10]}")
            elif method == "eth_getTransactionCount":
                res = "0x0"
            elif method in ("eth_estimateGas", "eth_maxPriorityFeePerGas", "eth_gasPrice"):
                res = "0x5208"
            elif method == "eth_sendRawTransaction":
                if self.mode == "published":
                    snap = signed.snapshot
                    self.head = [
                        bytes.fromhex(snap.digest),
                        int(snap.root),
                        snap.revision,
                        snap.issued_at,
                        snap.expires_at,
                        150,
                        1,
                        2,
                    ]
                    self.attested = True
                elif self.mode == "pending":
                    self.attested = True
                elif self.mode == "halted":
                    self.is_halted = True
                elif self.mode == "unrecorded":
                    self.attested = False
                res = "0x" + "cd" * 32
            elif method == "eth_getTransactionReceipt":
                res = {
                    "transactionHash": "0x" + "cd" * 32,
                    "status": "0x1",
                    "blockNumber": "0x8",
                    "blockHash": "0x" + "ef" * 32,
                    "logs": [],
                    "transactionIndex": "0x0",
                    "cumulativeGasUsed": "0x1",
                    "gasUsed": "0x1",
                    "contractAddress": None,
                    "from": account.address,
                    "to": CONTRACT,
                    "logsBloom": "0x" + "00" * 256,
                    "effectiveGasPrice": "0x1",
                    "type": "0x2",
                }
            else:  # pragma: no cover
                raise AssertionError(method)
            return {"jsonrpc": "2.0", "id": 1, "result": res}

    base_argv = [
        "--artifact",
        str(tmp_path / "tree.json"),
        "--approval",
        str(tmp_path / "approval.json"),
        "--trust",
        str(tmp_path / "trust.json"),
        "--target",
        "quorum",
        "--contract",
        CONTRACT,
        "--chain-id",
        "31337",
        "--runtime-sha256",
        hashlib.sha256(CODE).hexdigest(),
    ]
    env = {"PILOT_PUBLISHER_PRIVATE_KEY": account.key.hex(), "SKIP_CONFIRM": "1"}

    # 1. Pending 1-of-2 vote exits 2 (not 0!) and never claims "Published sanctions head"
    rc_pending = publish_cli.main(base_argv, web3=Web3(_QuorumProvider("pending")), environ=env, clock=lambda: 150)
    out_pending = capsys.readouterr().out
    assert rc_pending == 2
    assert "pending quorum attestation" in out_pending and "Published sanctions head" not in out_pending

    # 2. --allow-pending exits 0 with explicit pending message
    rc_allow = publish_cli.main(
        base_argv + ["--allow-pending"], web3=Web3(_QuorumProvider("pending")), environ=env, clock=lambda: 150
    )
    assert rc_allow == 0
    assert "pending quorum attestation" in capsys.readouterr().out

    # 3. Finalized 2-of-2 head prints "Published sanctions head" and exits 0
    rc_pub = publish_cli.main(base_argv, web3=Web3(_QuorumProvider("published")), environ=env, clock=lambda: 150)
    assert rc_pub == 0
    assert "Published sanctions head" in capsys.readouterr().out

    # 4. Disagreement halt and unrecorded attestation both fail closed with exit 1
    assert publish_cli.main(base_argv, web3=Web3(_QuorumProvider("halted")), environ=env, clock=lambda: 150) == 1
    assert "disagreement halt" in capsys.readouterr().err
    assert publish_cli.main(base_argv, web3=Web3(_QuorumProvider("unrecorded")), environ=env, clock=lambda: 150) == 1
    assert "neither finalized nor recorded" in capsys.readouterr().err

    # Direct _verify_published with quorum_context=None fails closed when head didn't update
    p_unupd = _QuorumProvider("pending")
    w3_unupd = Web3(p_unupd)
    contract = w3_unupd.eth.contract(
        address=Web3.to_checksum_address(CONTRACT), abi=publish_cli.PILOT_QUORUM_CHECKPOINT_ABI
    )
    with pytest.raises(publish_cli.PublishError, match="head was not updated"):
        publish_cli._verify_published(
            "quorum", contract, b"\x01" * 32, b"\x02" * 32, signed.snapshot, {"blockNumber": 8}
        )

    # W2-#14: read_quorum_checkpoint pins all 3 eth_call RPCs to block 0x7 and detects mid-read reorg
    p_read = _QuorumProvider("published")
    head = read_quorum_checkpoint(Web3(p_read), CONTRACT, tenant_id="tenant-a", root_scope_id="11" * 32)
    assert head.is_current is True and head.halted is False
    assert p_read.call_blocks == ["0x7", "0x7", "0x7"]
    assert (
        len(quorum_proposal_key(b"\x01" * 32, b"\x02" * 32, config_epoch=1, expected_revision=0, approval_revision=1))
        == 32
    )

    p_reorg = _QuorumProvider("published")
    p_reorg.reorg = True
    with pytest.raises(ValueError, match="changed during read"):
        read_quorum_checkpoint(Web3(p_reorg), CONTRACT, tenant_id="tenant-a", root_scope_id="11" * 32)


# ---------------------------------------------------------------------------
# W2-#10: EU sanctions XML parsing (tag-adjacent addresses & malformed XML)
# ---------------------------------------------------------------------------


async def test_w2_10_eu_sanctions_xml_parses_tag_adjacent_and_rejects_malformed():
    addr_text = "0x1111111111111111111111111111111111111111"
    addr_attr = "0x2222222222222222222222222222222222222222"
    addr_tail = "0x3333333333333333333333333333333333333333"
    valid_xml = (
        f"<export><entity><remark>{addr_text}</remark>"
        f'<identification number="{addr_attr}"/>{addr_tail}</entity></export>'
    ).encode()
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _req: httpx.Response(200, content=valid_xml))
    ) as client:
        addresses, meta = await sanctions_builder.fetch_eu_sanctions_xml(client)
    assert meta["fetched"] is True and meta["error"] is None
    assert set(addresses) == {addr_text, addr_attr, addr_tail}

    # Malformed XML HTTP 200 must leave fetched=False and report parse error
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _req: httpx.Response(200, content=b"<export><broken"))
    ) as client:
        bad_addrs, bad_meta = await sanctions_builder.fetch_eu_sanctions_xml(client)
    assert bad_addrs == [] and bad_meta["fetched"] is False and bad_meta["error"]


# ---------------------------------------------------------------------------
# W2-#13: Custody stable evidence_digest & Fireblocks same-ms sequence ordering
# ---------------------------------------------------------------------------


def test_w2_13_custody_resigned_retry_and_fireblocks_same_millisecond_events():
    secret = b"\x42" * 32
    verifier = CustodyWebhookVerifier(scheme="hmac-sha256", key_bytes=secret)
    scope = TransferScope(
        tenant_id="tenant-a", transfer_id="tx-1", chain_id="11155111", registry_address="0x" + "12" * 20
    )
    binding = CustodyWebhookBinding(
        provider="bitgo",
        provider_transfer_id="bt-1",
        asset_id="eip155:11155111/erc20:0x" + "aa" * 20,
        source_id="bitgo-main",
        scope=scope,
    )
    raw = json.dumps(
        {
            "provider": "bitgo",
            "event_id": "evt-001",
            "provider_transfer_id": "bt-1",
            "asset_id": binding.asset_id,
            "status": "COMPLETED",
            "sequence": 1,
            "occurred_at": 1700000000,
        }
    ).encode()

    def _sig(ts: int) -> str:
        msg = b"clearproof/custody-webhook/v1\0" + str(ts).encode("ascii") + b"\0" + raw
        return hmac.new(secret, msg, hashlib.sha256).hexdigest()

    ev1 = verifier.verify(raw, signature_hex=_sig(1700000010), timestamp=1700000010, binding=binding, now=1700000015)
    ev2 = verifier.verify(raw, signature_hex=_sig(1700000025), timestamp=1700000025, binding=binding, now=1700000030)
    assert ev1.evidence_digest == ev2.evidence_digest
    assert ev1 == ev2

    # Fireblocks: distinct events at the exact same createdAt millisecond do not collide and order causally
    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = {
        k: v
        for k, v in json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key())).items()
        if k in ("kty", "n", "e")
    }
    jwk.update(kid="synthetic-key", alg="RS512", use="sig")
    fb_verifier = FireblocksVerifier(
        json.dumps({"keys": [jwk]}).encode(), valid_from=FIREBLOCKS_NOW - 100000, valid_until=FIREBLOCKS_NOW + 100000
    )
    from src.adapters.fireblocks import FireblocksBinding

    fb_binding = FireblocksBinding(
        workspace_id="33333333-3333-4333-8333-333333333333",
        transaction_id="22222222-2222-4222-8222-222222222222",
        external_transaction_id="synthetic-transfer-a",
        provider_asset_id="USDC_ETH_TEST3",
        source_id="fireblocks-simulator",
        scope=TransferScope(
            tenant_id="tenant-a", transfer_id="transfer-a", chain_id="1", registry_address="0x" + "12" * 20
        ),
    )
    base = json.loads(FIREBLOCKS_FIXTURE.read_bytes())
    events = []
    for eid, etype, st in (
        ("evt-1", "transaction.created", "SUBMITTED"),
        ("evt-2", "transaction.status.updated", "BROADCASTING"),
        ("evt-3", "transaction.status.updated", "CONFIRMING"),
        ("evt-4", "transaction.status.updated", "COMPLETED"),
    ):
        payload = {**base, "id": eid, "eventType": etype, "data": {**base["data"], "status": st}}
        body = json.dumps(payload).encode()
        ev = fb_verifier.verify(body, sign_fireblocks(body, key), fb_binding, now_ms=FIREBLOCKS_NOW)
        events.append(TransferEvent(**ev.model_dump(), ingested_at=FIREBLOCKS_NOW // 1000))
    seqs = [e.source_sequence for e in events]
    assert seqs == sorted(seqs) and len(set(seqs)) == 4
    report = reconcile(fb_binding.scope, tuple(events), now=FIREBLOCKS_NOW // 1000)
    assert report.states["custody"] == "completed"

    # Non-string / empty event id fails closed
    bad_id = json.dumps({**base, "id": ""}).encode()
    with pytest.raises(FireblocksError):
        fb_verifier.verify(bad_id, sign_fireblocks(bad_id, key), fb_binding, now_ms=FIREBLOCKS_NOW)
