"""Unit regression tests for Track E peer-audit findings (W2-#6, W2-#8, W2-#9, W2-#10, W2-#13, W2-#14)."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
from types import SimpleNamespace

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
from src.chain.pilot_checkpoint import tenant_checkpoint_hash
from src.chain.pilot_quorum import quorum_proposal_key, read_quorum_checkpoint
from src.protocol.root_snapshot import root_scope_id
from src.prover.proof_job_worker import ProofJobWorker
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


async def test_w2_6_proof_job_worker_backs_off_on_kms_outage_without_crashing(monkeypatch):
    calls = 0
    stop = asyncio.Event()
    waits: list[float] = []

    class _StubQueue:
        async def claim(self, *, can_claim=None):
            nonlocal calls
            calls += 1
            if calls <= 2:
                raise KeyProviderUnavailableError("vault unreachable")
            stop.set()
            return None

    async def _fake_wait_for(coro, timeout):
        waits.append(timeout)
        coro.close()
        raise TimeoutError

    monkeypatch.setattr(asyncio, "wait_for", _fake_wait_for)
    worker = ProofJobWorker(SimpleNamespace(queue=_StubQueue(), can_claim=None))
    await worker.run(stop)
    assert calls == 3
    assert waits == [1.0, 2.0, 1.0]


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

    t_hash = tenant_checkpoint_hash(signed.snapshot.tenant_id)
    s_hash = bytes.fromhex(root_scope_id(signed.snapshot))
    op_attested_topic = Web3.keccak(text="OperatorAttested(bytes32,bytes32,uint64,address,bytes32,uint256,uint8)").hex()
    published_topic = Web3.keccak(
        text="QuorumCheckpointPublished(bytes32,bytes32,bytes32,uint256,uint64,uint64,uint64,uint64,uint8)"
    ).hex()
    halted_topic = Web3.keccak(text="QuorumDisagreementHalted(bytes32,bytes32,uint64,uint256,uint256,address)").hex()

    def _log(topics: list[str], data_hex: str, index: int = 0) -> dict:
        return {
            "address": Web3.to_checksum_address(CONTRACT),
            "topics": [t if t.startswith("0x") else "0x" + t for t in topics],
            "data": "0x" + data_hex,
            "blockNumber": "0x8",
            "transactionHash": "0x" + "cd" * 32,
            "transactionIndex": "0x0",
            "blockHash": "0x" + "ef" * 32,
            "logIndex": hex(index),
            "removed": False,
        }

    def _op_attested_log(index: int = 0) -> dict:
        snap = signed.snapshot
        rev_topic = encode(["uint64"], [snap.revision]).hex()
        data = encode(
            ["address", "bytes32", "uint256", "uint8"],
            [account.address, bytes.fromhex(snap.digest), int(snap.root), 1],
        ).hex()
        return _log([op_attested_topic, t_hash.hex(), s_hash.hex(), rev_topic], data, index=index)

    def _published_log(index: int = 1) -> dict:
        snap = signed.snapshot
        data = encode(
            ["uint256", "uint64", "uint64", "uint64", "uint64", "uint8"],
            [int(snap.root), snap.revision, snap.issued_at, snap.expires_at, 1, 2],
        ).hex()
        return _log([published_topic, t_hash.hex(), s_hash.hex(), snap.digest], data, index=index)

    def _halted_log(index: int = 0) -> dict:
        snap = signed.snapshot
        rev_topic = encode(["uint64"], [snap.revision]).hex()
        data = encode(
            ["uint256", "uint256", "address"],
            [int(snap.root), int(snap.root) + 1, account.address],
        ).hex()
        return _log([halted_topic, t_hash.hex(), s_hash.hex(), rev_topic], data, index=index)

    class _QuorumProvider(BaseProvider):
        def __init__(self, mode: str):
            super().__init__()
            self.mode = mode
            self.block_hash_calls = 0
            self.call_blocks: list = []
            self.reorg = False
            self.head = [bytes(32), 0, 0, 0, 0, 0, 0, 0]
            self.is_halted = False
            self.is_current = True
            self.config_epoch = 1
            self.receipt_logs: list[dict] = []
            self.include_block_hash = True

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
                    res = "0x" + encode(["bool"], [self.is_current]).hex()
                elif data.startswith(HALTED):
                    res = "0x" + encode(["bool"], [self.is_halted]).hex()
                elif data.startswith(THRESHOLDS):
                    res = "0x" + encode(["uint8"], [2]).hex()
                elif data.startswith(CONFIG_EPOCHS):
                    res = "0x" + encode(["uint64"], [self.config_epoch]).hex()
                elif data.startswith(IS_OPERATOR):
                    res = "0x" + encode(["bool"], [True]).hex()
                elif data.startswith(PAUSED):
                    res = "0x" + encode(["bool"], [False]).hex()
                elif data.startswith(HAS_ATTESTED):
                    res = "0x" + encode(["bool"], [False]).hex()
                else:  # pragma: no cover
                    raise AssertionError(f"Unexpected call {data[:10]}")
            elif method == "eth_getTransactionCount":
                res = "0x0"
            elif method in ("eth_estimateGas", "eth_maxPriorityFeePerGas", "eth_gasPrice"):
                res = "0x5208"
            elif method == "eth_sendRawTransaction":
                snap = signed.snapshot
                if self.mode == "published":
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
                    self.receipt_logs = [_op_attested_log(0), _published_log(1)]
                elif self.mode == "published_same_block_by_peer":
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
                    self.receipt_logs = [_op_attested_log(0)]
                elif self.mode == "published_superseded_same_block":
                    # This tx published revision N, and a later tx in the same block published N+1!
                    self.head = [
                        bytes.fromhex("99" * 32),
                        int(snap.root) + 1,
                        snap.revision + 1,
                        snap.issued_at,
                        snap.expires_at,
                        150,
                        1,
                        2,
                    ]
                    self.is_current = True
                    self.receipt_logs = [_op_attested_log(0), _published_log(1)]
                elif self.mode == "published_rotated_not_current":
                    # This tx published revision N, then a later tx rotated quorum so isCurrent() is False!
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
                    self.is_current = False
                    self.receipt_logs = [_op_attested_log(0), _published_log(1)]
                elif self.mode == "attested_superseded_same_block":
                    self.head = [
                        bytes.fromhex("99" * 32),
                        int(snap.root) + 1,
                        snap.revision + 1,
                        snap.issued_at,
                        snap.expires_at,
                        150,
                        1,
                        2,
                    ]
                    self.is_current = True
                    self.receipt_logs = [_op_attested_log(0)]
                elif self.mode == "attested_rotated_not_current":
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
                    self.is_current = False
                    self.receipt_logs = [_op_attested_log(0)]
                elif self.mode == "published_head_mismatch":
                    self.receipt_logs = [_published_log(0)]
                elif self.mode == "pending":
                    self.receipt_logs = [_op_attested_log(0)]
                elif self.mode == "pending_epoch_rotated":
                    self.config_epoch = 2
                    self.receipt_logs = [_op_attested_log(0)]
                elif self.mode == "halted":
                    self.is_halted = True
                    self.receipt_logs = [_halted_log(0)]
                elif self.mode == "halted_then_cleared_same_block":
                    # halted(tenant) at block end is False, yet receipt emitted QuorumDisagreementHalted!
                    self.is_halted = False
                    self.receipt_logs = [_halted_log(0)]
                elif self.mode == "unrecorded":
                    self.receipt_logs = []
                res = "0x" + "cd" * 32
            elif method == "eth_getTransactionReceipt":
                res = {
                    "transactionHash": "0x" + "cd" * 32,
                    "status": "0x1",
                    "blockNumber": "0x8",
                    "blockHash": "0x" + "ef" * 32,
                    "logs": self.receipt_logs,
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

    # 1. Pending 1-of-2 vote exits 2 (not 0!), including when configEpoch rotated or a different
    # proposal jumped head to revision N+1 in the same block without publishing revision N
    for mode in ("pending", "pending_epoch_rotated", "attested_superseded_same_block"):
        rc_pending = publish_cli.main(base_argv, web3=Web3(_QuorumProvider(mode)), environ=env, clock=lambda: 150)
        out_pending = capsys.readouterr().out
        assert rc_pending == 2
        assert "pending quorum attestation" in out_pending and "Published sanctions head" not in out_pending

    # 2. --allow-pending exits 0 with explicit pending message
    rc_allow = publish_cli.main(
        base_argv + ["--allow-pending"], web3=Web3(_QuorumProvider("pending")), environ=env, clock=lambda: 150
    )
    assert rc_allow == 0
    assert "pending quorum attestation" in capsys.readouterr().out

    # 3. Finalized 2-of-2 head (including same-block superseding revision N+1 after THIS tx published N) exits 0
    for mode in (
        "published",
        "published_same_block_by_peer",
        "published_superseded_same_block",
    ):
        prov = _QuorumProvider(mode)
        rc_pub = publish_cli.main(base_argv, web3=Web3(prov), environ=env, clock=lambda: 150)
        out_pub = capsys.readouterr().out
        assert rc_pub == 0
        assert "Published sanctions head" in out_pub
        receipt_ref = {"blockHash": "0x" + "ef" * 32, "requireCanonical": True}
        assert prov.call_blocks[-3:] == [receipt_ref, receipt_ref, receipt_ref]
        if "superseded" in mode:
            assert f"current head advanced in same block to revision {signed.snapshot.revision + 1}" in out_pub

    # 4. Disagreement halt, quorum rotation making head non-current, head mismatch, and unrecorded fail closed (exit 1)
    for mode, expected_err in (
        ("halted", "disagreement halt"),
        ("halted_then_cleared_same_block", "disagreement halt"),
        ("published_rotated_not_current", "not current at receipt block"),
        ("attested_rotated_not_current", "not current at receipt block"),
        ("published_head_mismatch", "not current at receipt block"),
        ("unrecorded", "did not record publication or operator attestation"),
    ):
        assert publish_cli.main(base_argv, web3=Web3(_QuorumProvider(mode)), environ=env, clock=lambda: 150) == 1
        assert expected_err in capsys.readouterr().err

    # Receipt missing canonical blockHash fails closed
    p_nohash = _QuorumProvider("published")
    w3_nohash = Web3(p_nohash)
    c_nohash = w3_nohash.eth.contract(
        address=Web3.to_checksum_address(CONTRACT), abi=publish_cli.PILOT_QUORUM_CHECKPOINT_ABI
    )
    with pytest.raises(publish_cli.PublishError, match="missing canonical blockHash"):
        publish_cli._verify_published(
            "quorum", c_nohash, t_hash, s_hash, signed.snapshot, {"blockNumber": 8, "logs": []}, web3=w3_nohash
        )

    # W2-#14: read_quorum_checkpoint pins all 3 eth_call RPCs to canonical blockHash (EIP-1898) and detects reorg
    p_read = _QuorumProvider("published")
    head = read_quorum_checkpoint(Web3(p_read), CONTRACT, tenant_id="tenant-a", root_scope_id="11" * 32)
    assert head.is_current is True and head.halted is False
    expected_ref = {"blockHash": "0x" + "ab" * 32, "requireCanonical": True}
    assert p_read.call_blocks == [expected_ref, expected_ref, expected_ref]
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
    addr_outside = "0x4444444444444444444444444444444444444444"
    valid_xml = (
        f'<export><sanctionEntity logicalId="42"><nameAlias wholeName="Synthetic"/><remark>{addr_text}</remark>'
        f'<identification number="{addr_attr}"/>{addr_tail}</sanctionEntity>{addr_outside}</export>'
    ).encode()
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda _req: httpx.Response(200, content=valid_xml))
    ) as client:
        addresses, meta = await sanctions_builder.fetch_eu_sanctions_xml(client)
    assert meta["fetched"] is True and meta["error"] is None
    assert set(addresses) == {addr_text, addr_attr, addr_tail}
    assert addr_outside not in addresses

    # Valid EU/OFAC feeds with zero ETH addresses are still accepted (fetched=True, addresses_found=0)
    for fetcher, valid_zero_eth in (
        (
            sanctions_builder.fetch_ofac_sdn_xml,
            b"<sdnList><sdnEntry><uid>1</uid><sdnType>Entity</sdnType></sdnEntry></sdnList>",
        ),
        (
            sanctions_builder.fetch_ofac_consolidated_xml,
            (
                b'<Sanctions><DistinctParties><DistinctParty FixedRef="9">'
                b'<Profile ID="9"/></DistinctParty></DistinctParties></Sanctions>'
            ),
        ),
        (
            sanctions_builder.fetch_eu_sanctions_xml,
            (
                b'<export><sanctionEntity euReferenceNumber="EU.1.2">'
                b'<subjectType code="person"/></sanctionEntity></export>'
            ),
        ),
    ):
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(lambda _req, b=valid_zero_eth: httpx.Response(200, content=b))
        ) as client:
            zero_addrs, zero_meta = await fetcher(client)
        assert zero_addrs == [] and zero_meta["fetched"] is True and zero_meta["addresses_found"] == 0

    # Malformed XML, wrong-root error XML, empty stub entries, partially malformed feeds, and misplaced entries fail
    bad_cases = (
        (sanctions_builder.fetch_ofac_sdn_xml, b"<error>down</error>"),
        (sanctions_builder.fetch_ofac_sdn_xml, b"<sdnList><sdnEntry/></sdnList>"),
        (
            sanctions_builder.fetch_ofac_sdn_xml,
            b"<sdnList><sdnEntry><uid>1</uid><sdnType>Entity</sdnType></sdnEntry><sdnEntry/></sdnList>",
        ),
        (
            sanctions_builder.fetch_ofac_sdn_xml,
            b"<sdnList><wrapper><sdnEntry><uid>1</uid><sdnType>Entity</sdnType></sdnEntry></wrapper></sdnList>",
        ),
        (sanctions_builder.fetch_ofac_consolidated_xml, b"<error>down</error>"),
        (sanctions_builder.fetch_ofac_consolidated_xml, b"<Sanctions><DistinctParty/></Sanctions>"),
        (
            sanctions_builder.fetch_ofac_consolidated_xml,
            b"<Sanctions><DistinctParties><DistinctParty/></DistinctParties></Sanctions>",
        ),
        (
            sanctions_builder.fetch_ofac_consolidated_xml,
            (
                b'<Sanctions><DistinctParties><DistinctParty FixedRef="1"><Profile ID="1"/></DistinctParty>'
                b"<DistinctParty/></DistinctParties></Sanctions>"
            ),
        ),
        (sanctions_builder.fetch_eu_sanctions_xml, b"<export><broken"),
        (sanctions_builder.fetch_eu_sanctions_xml, b"<error>maintenance</error>"),
        (sanctions_builder.fetch_eu_sanctions_xml, b"<export/>"),
        (sanctions_builder.fetch_eu_sanctions_xml, b"<export><sanctionEntity/></export>"),
        (
            sanctions_builder.fetch_eu_sanctions_xml,
            b'<export><sanctionEntity logicalId="1"><nameAlias/></sanctionEntity><sanctionEntity/></export>',
        ),
        (
            sanctions_builder.fetch_eu_sanctions_xml,
            b'<export><wrapper><sanctionEntity logicalId="1"><nameAlias/></sanctionEntity></wrapper></export>',
        ),
    )
    for fetcher, bad_body in bad_cases:
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(lambda _req, b=bad_body: httpx.Response(200, content=b))
        ) as client:
            bad_addrs, bad_meta = await fetcher(client)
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
        ("evt-0", "transaction.status.updated", "COMPLETED"),
        ("evt-1", "transaction.created", "SUBMITTED"),
        ("evt-2", "transaction.status.updated", "BROADCASTING"),
        ("evt-3", "transaction.status.updated", "CONFIRMING"),
    ):
        payload = {**base, "id": eid, "eventType": etype, "data": {**base["data"], "status": st}}
        body = json.dumps(payload).encode()
        ev = fb_verifier.verify(body, sign_fireblocks(body, key), fb_binding, now_ms=FIREBLOCKS_NOW)
        events.append(TransferEvent(**ev.model_dump(), ingested_at=FIREBLOCKS_NOW // 1000))
    seqs = [e.source_sequence for e in events]
    assert seqs == [1700000000000] * 4
    report = reconcile(
        fb_binding.scope,
        tuple(events),
        now=FIREBLOCKS_NOW // 1000,
        allow_equal_sequence_sources=frozenset({"fireblocks-simulator"}),
    )
    assert report.states["custody"] == "completed" and len(report.timeline) == 4
    # Same-millisecond Fireblocks timeline orders by custody lifecycle rank (never completed before created/submitted!)
    assert [e.state for e in report.timeline] == ["created", "submitted", "submitted", "completed"]

    # Historical scaled Fireblocks sequence (same-second older created_ms * 2048 + ...) must NOT outrank
    # a newer raw-ms event in EITHER custody state OR report.timeline ordering!
    older_scaled = events[1].model_copy(
        update={
            "source_event_id": "evt-legacy-old",
            "source_sequence": 1700000000100 * 2048 + 768,
            "occurred_at": 1700000000,
            "state": "failed",
        }
    )
    newer_raw = events[0].model_copy(
        update={
            "source_event_id": "evt-new-raw",
            "source_sequence": 1700000000200,
            "occurred_at": 1700000000,
        }
    )
    mixed_report = reconcile(
        fb_binding.scope,
        (older_scaled, newer_raw),
        now=FIREBLOCKS_NOW // 1000,
        allow_equal_sequence_sources=frozenset({"fireblocks-simulator"}),
    )
    assert mixed_report.states["custody"] == "completed"
    assert [e.source_event_id for e in mixed_report.timeline] == ["evt-legacy-old", "evt-new-raw"]

    # Non-string / empty event id fails closed
    bad_id = json.dumps({**base, "id": ""}).encode()
    with pytest.raises(FireblocksError):
        fb_verifier.verify(bad_id, sign_fireblocks(bad_id, key), fb_binding, now_ms=FIREBLOCKS_NOW)
