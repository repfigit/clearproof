"""Unit tests for Track C fixes: W3-#4 wallet RPC chain check, W3-#1 backfill API, W3-#2 legacy quorum."""

from __future__ import annotations

import base64
import hashlib
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from eth_abi import encode as abi_encode
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.api.config import WalletOwnershipConfig
from src.api.middleware.auth import JWTAuthDependency
from src.api.middleware.principal import TenantPrincipalDependency
from src.api.routes import authorization as auth_route
from src.api.routes import roots_quorum as quorum_route
from src.api.routes import wallet_ownership as wallet_route
from src.auth.principal import Principal
from src.chain.wallet_account import (
    ERC_6492_MAGIC_SUFFIX,
    WalletAccountChainIdError,
    WalletAccountChainMismatchError,
    account_code,
    assert_rpc_chain_id,
    verify_signature,
)
from src.protocol.canonical import record_digest
from src.protocol.root_quorum import QuorumAttestedRoot, RootQuorumPolicy, sign_operator_attestation
from src.protocol.root_snapshot import RootAuthority, RootSnapshot, SignedRootSnapshot, root_scope_id
from src.services.quorum_roots import (
    QUORUM_HEAD_KIND,
    QuorumPublishRequest,
    QuorumRootService,
    quorum_head_record_id,
    read_quorum_head,
    resolve_root_head,
)
from src.services.transfer_consumption_backfill import (
    TransferConsumptionBackfillService,
    validate_retained_authorized_proof,
)
from src.services.wallet_ownership import WalletOwnershipError, WalletOwnershipService
from src.storage.keyring import KeyRing, KeyVersion
from src.storage.pilot import RecordConflict, RecordSnapshot, ReplayConflict, TransferConsumptionIndexIncomplete
from src.storage.pilot_cipher import RecordCipher


def _fake_w3(*, chain_id=31337, chain_exc=None, code=b"\x60\x00", call_ret=None):
    async def _get_chain_id():
        if chain_exc is not None:
            raise chain_exc
        return chain_id

    async def _get_code(_addr):
        return code

    async def _call(_tx):
        return call_ret if call_ret is not None else bytes.fromhex("1626ba7e" + "00" * 28)

    class _Eth:
        @property
        def chain_id(self):
            return _get_chain_id()

        get_code = staticmethod(_get_code)
        call = staticmethod(_call)

    return SimpleNamespace(eth=_Eth())


@pytest.mark.asyncio
async def test_assert_rpc_chain_id_and_wallet_account_chain_guard():
    w3_ok = _fake_w3(chain_id=31337)
    assert await assert_rpc_chain_id(w3_ok, 31337) == 31337

    for bad_expected in (0, -1, True, "31337"):
        with pytest.raises(ValueError, match="positive integer"):
            await assert_rpc_chain_id(w3_ok, bad_expected)

    w3_wrong = _fake_w3(chain_id=1)
    with pytest.raises(WalletAccountChainMismatchError, match="does not match expected chain_id 31337"):
        await assert_rpc_chain_id(w3_wrong, 31337)

    w3_bool = _fake_w3(chain_id=True)
    with pytest.raises(WalletAccountChainMismatchError):
        await assert_rpc_chain_id(w3_bool, 1)

    w3_err = _fake_w3(chain_exc=ConnectionError("boom"))
    with pytest.raises(WalletAccountChainIdError, match="eth_chainId failed"):
        await assert_rpc_chain_id(w3_err, 31337)

    # account_code enforces expected_chain_id when supplied
    assert await account_code(w3_ok, "0x" + "11" * 20, expected_chain_id=31337) == "0x6000"
    with pytest.raises(WalletAccountChainMismatchError):
        await account_code(w3_wrong, "0x" + "11" * 20, expected_chain_id=31337)

    # verify_signature enforces expected_chain_id on both ERC-1271 and ERC-6492 paths
    assert await verify_signature(w3_ok, "0x" + "11" * 20, b"\x01" * 32, "0x" + "ab" * 64, expected_chain_id=31337) == (
        True,
        "erc-1271",
    )
    with pytest.raises(WalletAccountChainMismatchError):
        await verify_signature(w3_wrong, "0x" + "11" * 20, b"\x01" * 32, "0x" + "ab" * 64, expected_chain_id=31337)

    erc6492_sig = (
        "0x"
        + abi_encode(["address", "bytes", "bytes"], ["0x" + "22" * 20, b"\xaa", b"\xbb"]).hex()
        + ERC_6492_MAGIC_SUFFIX[2:]
    )
    w3_6492 = _fake_w3(chain_id=31337, call_ret=(1).to_bytes(32, "big"))
    assert await verify_signature(w3_6492, "0x" + "11" * 20, b"\x01" * 32, erc6492_sig, expected_chain_id=31337) == (
        True,
        "erc-6492",
    )
    with pytest.raises(WalletAccountChainMismatchError):
        await verify_signature(w3_wrong, "0x" + "11" * 20, b"\x01" * 32, erc6492_sig, expected_chain_id=31337)

    # Non-batching client mid-call network switch (chain changes between pre-check and post-check) fails closed!
    chain_seq = iter([31337, 1])

    class _SwitchEth:
        @property
        def chain_id(self):
            async def _next():
                return next(chain_seq)

            return _next()

        @staticmethod
        async def get_code(_addr):
            return b""

    with pytest.raises(WalletAccountChainMismatchError):
        await account_code(SimpleNamespace(eth=_SwitchEth()), "0x" + "11" * 20, expected_chain_id=31337)

    # Non-batching client revert & error handling with expected_chain_id
    from web3 import AsyncHTTPProvider, AsyncWeb3
    from web3.exceptions import ContractLogicError, Web3RPCError

    class _ErrEth:
        def __init__(self, exc):
            self._exc = exc

        @property
        def chain_id(self):
            async def _cid():
                return 31337

            return _cid()

        async def get_code(self, _addr):
            raise self._exc

        async def call(self, _tx):
            raise self._exc

    assert await verify_signature(
        SimpleNamespace(eth=_ErrEth(ContractLogicError("reverted"))),
        "0x" + "11" * 20,
        b"\x01" * 32,
        erc6492_sig,
        expected_chain_id=31337,
    ) == (False, "erc-6492")
    with pytest.raises(WalletAccountChainIdError.__mro__[1], match="eth_getCode failed"):
        await account_code(
            SimpleNamespace(eth=_ErrEth(Web3RPCError({"code": -32000, "message": "err"}))),
            "0x" + "11" * 20,
            expected_chain_id=31337,
        )
    with pytest.raises(WalletAccountChainIdError.__mro__[1], match="eth_getCode failed"):
        await account_code(
            SimpleNamespace(eth=_ErrEth(RuntimeError("socket reset"))),
            "0x" + "11" * 20,
            expected_chain_id=31337,
        )

    # Real AsyncWeb3 JSON-RPC batch mode: [eth_chainId, eth_getCode / eth_call] in one single HTTP batch!
    real_w3 = AsyncWeb3(AsyncHTTPProvider("http://127.0.0.1:8545"))
    seen_batches = []

    async def _batch_ok(reqs):
        seen_batches.append(reqs)
        method = reqs[1][0]
        res = "0x6000" if method == "eth_getCode" else "0x1626ba7e" + "00" * 28
        return [{"jsonrpc": "2.0", "id": 1, "result": "0x7a69"}, {"jsonrpc": "2.0", "id": 2, "result": res}]

    batch_handler = [_batch_ok]

    async def _dispatch_batch(reqs):
        return await batch_handler[0](reqs)

    async def _single_chain(_method, _params):
        return {"jsonrpc": "2.0", "id": 1, "result": "0x7a69"}

    real_w3.provider.make_batch_request = _dispatch_batch
    real_w3.provider.make_request = _single_chain
    assert await account_code(real_w3, "0x" + "11" * 20, expected_chain_id=31337) == "0x6000"
    assert await verify_signature(
        real_w3, "0x" + "11" * 20, b"\x01" * 32, "0x" + "ab" * 64, expected_chain_id=31337
    ) == (
        True,
        "erc-1271",
    )
    assert seen_batches[0][0][0] == "eth_chainId" and seen_batches[0][1][0] == "eth_getCode"

    # Batch wrong chain_id fails closed with WalletAccountChainMismatchError
    async def _batch_wrong_chain(_reqs):
        return [{"jsonrpc": "2.0", "id": 1, "result": "0x1"}, {"jsonrpc": "2.0", "id": 2, "result": "0x"}]

    batch_handler[0] = _batch_wrong_chain
    with pytest.raises(WalletAccountChainMismatchError):
        await account_code(real_w3, "0x" + "11" * 20, expected_chain_id=31337)

    # Batch revert verifies eth_chainId and maps to False for eth_call / RPC error for eth_getCode
    async def _batch_revert(_reqs):
        return [
            {"jsonrpc": "2.0", "id": 1, "result": "0x7a69"},
            {"jsonrpc": "2.0", "id": 2, "error": {"code": 3, "message": "execution reverted"}},
        ]

    batch_handler[0] = _batch_revert
    assert await verify_signature(real_w3, "0x" + "11" * 20, b"\x01" * 32, erc6492_sig, expected_chain_id=31337) == (
        False,
        "erc-6492",
    )
    with pytest.raises(WalletAccountChainIdError.__mro__[1], match="eth_getCode failed"):
        await account_code(real_w3, "0x" + "11" * 20, expected_chain_id=31337)

    # Batch transport error and malformed response fail closed with WalletAccountChainIdError
    async def _batch_transport_err(_reqs):
        raise ConnectionError("network drop")

    batch_handler[0] = _batch_transport_err
    with pytest.raises(WalletAccountChainIdError, match="Chain-bound RPC batch failed"):
        await account_code(real_w3, "0x" + "11" * 20, expected_chain_id=31337)

    class _ShortBatchW3:
        def batch_requests(self):
            class _B:
                async def __aenter__(self):
                    return self

                async def __aexit__(self, *a):
                    return False

                def add(self, _x):
                    pass

                async def async_execute(self):
                    return [31337]

            return _B()

        eth = SimpleNamespace(chain_id=None, get_code=lambda _a: None)

    with pytest.raises(WalletAccountChainIdError, match="Malformed chain-bound RPC batch response"):
        await account_code(_ShortBatchW3(), "0x" + "11" * 20, expected_chain_id=31337)


@pytest.mark.asyncio
async def test_wallet_routes_wire_expected_chain_id_and_service_fails_closed():
    w3_wrong = _fake_w3(chain_id=1)
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(wallet_web3=w3_wrong)))

    probe = wallet_route.account_probe(request, expected_chain_id=31337)
    assert probe is not None
    with pytest.raises(WalletAccountChainMismatchError):
        await probe("0x" + "11" * 20)

    verifier = wallet_route.chain_verifier(request, expected_chain_id=31337)
    assert verifier is not None
    with pytest.raises(WalletAccountChainMismatchError):
        await verifier("0x" + "11" * 20, "msg", "0x" + "ab" * 64)

    # WalletOwnershipService._probe_delegation never swallows chain mismatch OR eth_chainId lookup failure
    principal = Principal(
        tenant_id="tenant-a",
        actor_id="actor-a",
        roles=("credential:issue", "evidence:decrypt"),
        issuer_dids=("did:web:issuer.example",),
    )
    cipher = RecordCipher(KeyRing(KeyVersion("k1", b"a" * 32, 0)))
    svc = WalletOwnershipService(
        SimpleNamespace(),
        cipher,
        principal,
        chain_id=31337,
        registry_address="0x" + "1" * 40,
        account_probe=probe,
    )
    with pytest.raises(WalletOwnershipError, match="does not match expected chain_id 31337"):
        await svc._probe_delegation("0x" + "11" * 20, now=100)

    w3_err = _fake_w3(chain_exc=ConnectionError("rpc down"))
    cfg = WalletOwnershipConfig(chain_id=31337, registry_address="0x" + "1" * 40)
    req_err = SimpleNamespace(
        app=SimpleNamespace(state=SimpleNamespace(wallet_web3=w3_err, wallet_ownership_config=cfg))
    )
    # Direct account_probe(req_err) resolves chain_id from config and propagates WalletAccountChainIdError
    probe_err = wallet_route.account_probe(req_err)
    svc_err = WalletOwnershipService(
        SimpleNamespace(),
        cipher,
        principal,
        chain_id=31337,
        registry_address="0x" + "1" * 40,
        account_probe=probe_err,
    )
    with pytest.raises(WalletOwnershipError, match="eth_chainId failed"):
        await svc_err._probe_delegation("0x" + "11" * 20, now=100)

    # Fresh cached delegation result still validates RPC chain_id, and force=True bypasses the cache.
    current_chain = [31337]
    probe_calls = []

    async def _dyn_chain_id():
        return current_chain[0]

    async def _dyn_code(_addr):
        probe_calls.append(_addr)
        return b""

    class _DynEth:
        @property
        def chain_id(self):
            return _dyn_chain_id()

        get_code = staticmethod(_dyn_code)

    req_dyn = SimpleNamespace(
        app=SimpleNamespace(
            state=SimpleNamespace(wallet_web3=SimpleNamespace(eth=_DynEth()), wallet_ownership_config=cfg)
        )
    )
    dyn_probe = wallet_route.account_probe(req_dyn)
    assert await dyn_probe.check_chain_id() == 31337

    log_rows: dict[tuple[str, str], tuple[int, dict]] = {}

    class _MiniTx:
        async def read(self, kind, rid):
            item = log_rows.get((kind, rid))
            return RecordSnapshot(*item) if item else None

        async def put(self, kind, rid, val, *, expected_revision=None):
            rev = (expected_revision or 0) + 1
            log_rows[(kind, rid)] = (rev, val)
            return rev

    class _MiniStore:
        def transaction(self):
            class _Ctx:
                async def __aenter__(self):
                    return _MiniTx()

                async def __aexit__(self, *args):
                    return False

            return _Ctx()

    svc_dyn = WalletOwnershipService(
        SimpleNamespace(),
        cipher,
        principal,
        chain_id=31337,
        registry_address="0x" + "1" * 40,
        account_probe=dyn_probe,
        delegation_recheck_seconds=3600,
    )
    svc_dyn.store = _MiniStore()
    fake_att = SimpleNamespace(
        attestation_id="aa" * 32,
        delegation={"checked": True, "delegated": False, "delegate": None, "checked_at": 1000, "reason": None},
        challenge=SimpleNamespace(credential=SimpleNamespace(subject_wallet="0x" + "11" * 20)),
    )

    # Cached fresh check succeeds while RPC stays on chain 31337 (no eth_getCode call).
    cached_ok = await svc_dyn._recheck_delegation(fake_att, now=1010)
    assert cached_ok["delegation"]["checked"] is True
    assert probe_calls == []

    # RPC switches to chain 1 -> cached fresh delegation check MUST fail closed!
    current_chain[0] = 1
    with pytest.raises(WalletOwnershipError, match="does not match expected chain_id 31337"):
        await svc_dyn._recheck_delegation(fake_att, now=1015)

    # Restore chain 31337 -> explicit force=True (delegation-check) bypasses cache and runs live probe!
    current_chain[0] = 31337
    forced = await svc_dyn._recheck_delegation(fake_att, now=1020, force=True)
    assert forced["delegation"]["checked"] is True
    assert len(probe_calls) == 1
    assert len(forced["history"]) == 1

    # Concurrent forced recheck committing delegated=True DURING chain_id_check() is observed immediately
    # after the RPC wait and rejects status() / issue_extension() under the tenant lock!
    from eth_account import Account
    from eth_account.messages import encode_defunct

    from src.protocol.credential import PilotCredential, holder_commitment
    from src.protocol.enrollment import EnrollmentConsent
    from src.protocol.wallet_ownership import WalletAttestationV2, WalletChallengeV2
    from src.services.wallet_ownership import WalletDelegationReview

    wallet_acct = Account.from_key(bytes([7]) * 32)
    cred_obj = PilotCredential(
        tenant_id="tenant-a",
        credential_nonce="bb" * 32,
        issuer_did="did:web:issuer.example",
        subject_wallet=wallet_acct.address.lower(),
        holder_commitment=holder_commitment("123456"),
        jurisdiction="DE",
        kyc_tier=2,
        sanctions_clear=True,
        issued_at=900,
        expires_at=5000,
    )
    consent = EnrollmentConsent(
        credential=cred_obj,
        chain_id=31337,
        registry_address="0x" + "1" * 40,
        consent_expires_at=1200,
    )
    csig = wallet_acct.sign_message(consent.signing_message()).signature.hex()
    if not csig.startswith("0x"):
        csig = "0x" + csig
    ch = WalletChallengeV2(
        tenant_id="tenant-a",
        actor_id="actor-a",
        credential=cred_obj,
        chain_id=31337,
        registry_address="0x" + "1" * 40,
        nonce="cc" * 32,
        timestamp=1000,
        expires_at=1300,
        siwe_domain="issuer.example",
        siwe_resource=f"urn:clearproof:credential:{cred_obj.credential_nonce}",
    )
    wsig = wallet_acct.sign_message(encode_defunct(text=ch.message())).signature.hex()
    if not wsig.startswith("0x"):
        wsig = "0x" + wsig
    att_v2 = WalletAttestationV2(
        attestation_id=ch.nonce,
        challenge=ch,
        signature=wsig,
        method="eoa",
        issued_at=1000,
        expires_at=87400,
        delegation={"checked": True, "delegated": False, "delegate": None, "checked_at": 1000, "reason": None},
    )
    race_rows: dict[tuple[str, str], tuple[int, dict]] = {
        (
            "credential",
            cred_obj.credential_nonce,
        ): (
            1,
            {
                "schema_version": "clearproof-enrolled-credential-v1",
                "consent": consent.model_dump(mode="json"),
                "signature": csig,
                "credential_commitment": cred_obj.commitment,
                "accepted_at": 950,
            },
        ),
        ("wallet-attestation", att_v2.attestation_id): (1, att_v2.model_dump(mode="json")),
    }

    class _RaceTx:
        tenant_id = "tenant-a"

        async def read(self, kind, rid):
            item = race_rows.get((kind, rid))
            return RecordSnapshot(*item) if item else None

        async def get(self, kind, rid):
            item = race_rows.get((kind, rid))
            return item[1] if item else None

        async def put(self, kind, rid, val, *, expected_revision=None):
            rev = (expected_revision or 0) + 1
            race_rows[(kind, rid)] = (rev, val)
            return rev

    class _RaceStore:
        def transaction(self):
            class _Ctx:
                async def __aenter__(self):
                    return _RaceTx()

                async def __aexit__(self, *args):
                    return False

            return _Ctx()

    async def _chain_check_with_concurrent_delegation():
        # Simulate a concurrent forced recheck committing delegated=True while status/issue_extension awaits RPC!
        race_rows[("wallet-delegation-log", att_v2.attestation_id)] = (
            1,
            {
                "entries": [
                    {
                        "checked": True,
                        "delegated": True,
                        "delegate": "0x" + "99" * 20,
                        "checked_at": 1005,
                        "reason": None,
                    }
                ]
            },
        )
        return 31337

    svc_race = WalletOwnershipService(
        SimpleNamespace(),
        cipher,
        principal,
        chain_id=31337,
        registry_address="0x" + "1" * 40,
        chain_id_check=_chain_check_with_concurrent_delegation,
        delegation_recheck_seconds=3600,
    )
    svc_race.store = _RaceStore()

    st = await svc_race.status(att_v2.attestation_id, now=1010)
    assert st["wallet_ownership_verified"] is False
    assert st["delegation"]["delegated"] is True
    assert "delegated" in (st["reason"] or "")

    # Reset delegation log and verify issue_extension also blocks commit if delegation lands during chain_id_check!
    race_rows.pop(("wallet-delegation-log", att_v2.attestation_id), None)
    with pytest.raises(WalletDelegationReview):
        await svc_race.issue_extension(att_v2.attestation_id, now=1010)
    assert ("wallet-extension", att_v2.attestation_id) not in race_rows

    # Also test the second race window: delegation commits AFTER _recheck_delegation returns,
    # before the final tenant-locked transaction in _active_outside_lock / status / issue_extension.
    race_rows.pop(("wallet-delegation-log", att_v2.attestation_id), None)
    orig_recheck = svc_race._recheck_delegation

    async def _recheck_then_delegate(*args, **kwargs):
        res = await orig_recheck(*args, **kwargs)
        race_rows[("wallet-delegation-log", att_v2.attestation_id)] = (
            1,
            {
                "entries": [
                    {
                        "checked": True,
                        "delegated": True,
                        "delegate": "0x" + "88" * 20,
                        "checked_at": 1006,
                        "reason": None,
                    }
                ]
            },
        )
        return res

    svc_race2 = WalletOwnershipService(
        SimpleNamespace(),
        cipher,
        principal,
        chain_id=31337,
        registry_address="0x" + "1" * 40,
        delegation_recheck_seconds=3600,
    )
    svc_race2.store = _RaceStore()
    orig_recheck = svc_race2._recheck_delegation
    with patch.object(svc_race2, "_recheck_delegation", side_effect=_recheck_then_delegate):
        with pytest.raises(WalletDelegationReview):
            await svc_race2.issue_extension(att_v2.attestation_id, now=1010)
    assert ("wallet-extension", att_v2.attestation_id) not in race_rows

    # Overlapping live rechecks: an earlier non-delegated commit never causes a conflicting
    # delegated observation to be discarded.
    race_rows.pop(("wallet-delegation-log", att_v2.attestation_id), None)

    async def _probe_with_concurrent_clean(_addr):
        race_rows[("wallet-delegation-log", att_v2.attestation_id)] = (
            1,
            {
                "entries": [
                    {
                        "checked": True,
                        "delegated": False,
                        "delegate": None,
                        "checked_at": 1009,
                        "reason": None,
                    }
                ]
            },
        )
        return {"delegated": True, "delegate": "0x" + "77" * 20, "indicator_malformed": False, "has_code": True}

    svc_overlap = WalletOwnershipService(
        SimpleNamespace(),
        cipher,
        principal,
        chain_id=31337,
        registry_address="0x" + "1" * 40,
        account_probe=_probe_with_concurrent_clean,
        delegation_recheck_seconds=3600,
    )
    svc_overlap.store = _RaceStore()
    overlap_res = await svc_overlap._recheck_delegation(att_v2, now=1010, force=True)
    assert overlap_res["delegation"]["delegated"] is True
    assert len(overlap_res["history"]) == 2
    assert overlap_res["history"][-1]["delegated"] is True

    # Symmetric overlap: a delayed clean probe MUST NOT overwrite/clear a concurrent delegated commit!
    race_rows.pop(("wallet-delegation-log", att_v2.attestation_id), None)

    async def _clean_probe_with_concurrent_delegation(_addr):
        race_rows[("wallet-delegation-log", att_v2.attestation_id)] = (
            1,
            {
                "entries": [
                    {
                        "checked": True,
                        "delegated": True,
                        "delegate": "0x" + "66" * 20,
                        "checked_at": 1009,
                        "reason": None,
                    }
                ]
            },
        )
        return {"delegated": False, "delegate": None, "indicator_malformed": False, "has_code": False}

    svc_sym = WalletOwnershipService(
        SimpleNamespace(),
        cipher,
        principal,
        chain_id=31337,
        registry_address="0x" + "1" * 40,
        account_probe=_clean_probe_with_concurrent_delegation,
        delegation_recheck_seconds=1,
    )
    svc_sym.store = _RaceStore()
    # Even when TTL has already elapsed (checked_at=1009 vs now=1020 with TTL=1),
    # an overlapping clean probe MUST NOT clear the concurrent delegated commit!
    sym_res = await svc_sym._recheck_delegation(att_v2, now=1020, force=True)
    assert sym_res["delegation"]["delegated"] is True
    assert len(sym_res["history"]) == 1
    assert sym_res["history"][-1]["delegated"] is True

    # A failed eth_getCode probe (checked=False) MUST NOT clear an existing delegation hold.
    async def _failing_code_probe(_addr):
        raise RuntimeError("eth_getCode timeout")

    svc_fail_probe = WalletOwnershipService(
        SimpleNamespace(),
        cipher,
        principal,
        chain_id=31337,
        registry_address="0x" + "1" * 40,
        account_probe=_failing_code_probe,
        delegation_recheck_seconds=1,
    )
    svc_fail_probe.store = _RaceStore()
    kept = await svc_fail_probe._recheck_delegation(att_v2, now=1030, force=True)
    assert kept["delegation"]["delegated"] is True
    assert len(kept["history"]) == 1

    # Pre-upgrade log with [delegated=True, checked=False] still recovers the earlier hold!
    race_rows[("wallet-delegation-log", att_v2.attestation_id)] = (
        2,
        {
            "entries": [
                {
                    "checked": True,
                    "delegated": True,
                    "delegate": "0x" + "55" * 20,
                    "checked_at": 1001,
                    "reason": None,
                },
                {
                    "checked": False,
                    "delegated": None,
                    "delegate": None,
                    "checked_at": 1005,
                    "reason": "delegation check failed: timeout",
                },
            ]
        },
    )
    st_preupgrade = await svc_fail_probe.status(att_v2.attestation_id, now=1040)
    assert st_preupgrade["wallet_ownership_verified"] is False
    assert st_preupgrade["delegation"]["delegated"] is True
    assert st_preupgrade["delegation"]["delegate"] == "0x" + "55" * 20
    with pytest.raises(WalletDelegationReview):
        await svc_fail_probe.issue_extension(att_v2.attestation_id, now=1040)

    # _effective_delegation with unchecked initial attestation + entries and with non-delegation attestation
    unchecked_att = SimpleNamespace(
        delegation={"checked": False, "delegated": None, "delegate": None, "checked_at": 1000, "reason": "none"}
    )
    assert WalletOwnershipService._effective_delegation(unchecked_att, [])["checked"] is False
    assert WalletOwnershipService._effective_delegation(SimpleNamespace(), []) is None

    # Failed status() returns the exact delegation evidence that caused the review error,
    # even if the log is later cleared before status() finishes returning.
    async def _recheck_delegated_then_cleared(*_args, **_kwargs):
        race_rows[("wallet-delegation-log", att_v2.attestation_id)] = (
            3,
            {"entries": [{"checked": True, "delegated": False, "delegate": None, "checked_at": 1012, "reason": None}]},
        )
        return {
            "delegation": {
                "checked": True,
                "delegated": True,
                "delegate": "0x" + "77" * 20,
                "checked_at": 1011,
                "reason": None,
            },
            "history": [],
        }

    with patch.object(svc_overlap, "_recheck_delegation", side_effect=_recheck_delegated_then_cleared):
        st_consistent = await svc_overlap.status(att_v2.attestation_id, now=1012)
    assert st_consistent["wallet_ownership_verified"] is False
    assert st_consistent["delegation"]["delegated"] is True
    assert st_consistent["delegation"]["delegate"] == "0x" + "77" * 20


def test_validate_retained_authorized_proof_rejects_malformed_and_mismatched():
    with pytest.raises(ValueError, match="missing required fields"):
        validate_retained_authorized_proof("tenant-a", "11" * 32, "22" * 32, None)
    with pytest.raises(ValueError, match="missing required fields"):
        validate_retained_authorized_proof("tenant-a", "11" * 32, "22" * 32, {"schema_version": "wrong"})

    base_bad_struct = {
        "schema_version": "clearproof-retained-proof-v1",
        "credential_id": "aa" * 32,
        "proof_digest": "bb" * 32,
        "signals": ["not-valid"],
        "fact_ids": [],
        "transfer_digest": "cc" * 32,
        "context_digest": "dd" * 32,
        "recipient_key_id": "ee" * 32,
        "information_signature_digest": "ff" * 32,
        "proof_base64": "!!!",
        "recipient_envelope": {},
        "transfer": {},
        "context": {},
    }
    with pytest.raises(ValueError, match="structural validation"):
        validate_retained_authorized_proof("tenant-a", "11" * 32, "22" * 32, base_bad_struct)

    # Structurally valid transfer/context/signals/base64, but mismatched nullifier/digest/proof_id
    proof_bytes = b"proof-payload"
    from src.protocol.transfer import Participant, Transfer, Valuation, VerificationContext

    asset_id = "eip155:11155111/erc20:0x" + "aa" * 20
    transfer = Transfer(
        schema_version="clearproof-transfer-v1",
        tenant_id="tenant-a",
        transfer_id="tx-1",
        nonce="12" * 32,
        originator=Participant(wallet="0x" + "11" * 20, kind="vasp", vasp_did="did:web:orig.example"),
        beneficiary=Participant(wallet="0x" + "22" * 20, kind="vasp", vasp_did="did:web:ben.example"),
        asset_id=asset_id,
        asset_registry_digest="34" * 32,
        amount_base_units="1000000",
        valuation=Valuation(
            schema_version="clearproof-valuation-v1",
            asset_id=asset_id,
            currency="USD",
            numerator="1",
            denominator="10000",
            observed_at=900,
            expires_at=3000,
            source_id="oracle-1",
            source_evidence_digest="56" * 32,
        ),
        usd_cents="100",
        jurisdiction="US",
        policy_digest="78" * 32,
        created_at=1000,
        expires_at=2000,
    )
    context = VerificationContext(
        schema_version="clearproof-verification-context-v1",
        tenant_id="tenant-a",
        transfer_digest=transfer.digest,
        deployment_chain_id="11155111",
        deployment_address="0x" + "33" * 20,
        policy_digest="78" * 32,
        artifact_manifest_digest="9a" * 32,
        proof_profile="pilot-transfer-v3",
        sanctions_snapshot_digest="3" * 64,
        issuer_snapshot_digest="2" * 64,
        issuance_snapshot_digest="1" * 64,
        revocation_snapshot_digest="4" * 64,
        evaluated_at=1000,
        max_transfer_age_seconds=300,
    )
    signals = ["1", "2", "3", "42", "5", "2000", "7", "8"]
    envelope = {"v": 2, "aad": "00" * 32}
    req = {
        "credential_id": "aa" * 32,
        "proof_digest": hashlib.sha256(proof_bytes).hexdigest(),
        "signals": signals,
        "fact_ids": [],
        "transfer_digest": transfer.digest,
        "context_digest": context.digest,
        "recipient_key_id": "ee" * 32,
        "information_signature_digest": "ff" * 32,
    }
    envelope_digest = record_digest("clearproof/pilot-envelope/v1", envelope)
    proof_id = record_digest("clearproof/authorized-proof/v1", {**req, "envelope_digest": envelope_digest})
    nullifier = format(42, "064x")
    stored = {
        "schema_version": "clearproof-retained-proof-v1",
        **req,
        "proof_base64": base64.b64encode(proof_bytes).decode("ascii"),
        "recipient_envelope": envelope,
        "transfer": transfer.model_dump(mode="json"),
        "context": context.model_dump(mode="json"),
    }
    assert validate_retained_authorized_proof("tenant-a", nullifier, proof_id, stored) == transfer.digest

    # Historical Format 2 (65bdb46: recipient_key_id + recipient_envelope, no information_signature_digest)
    req_v2 = {k: v for k, v in req.items() if k != "information_signature_digest"}
    proof_id_v2 = record_digest("clearproof/authorized-proof/v1", {**req_v2, "envelope_digest": envelope_digest})
    stored_v2 = {k: v for k, v in stored.items() if k != "information_signature_digest"}
    assert validate_retained_authorized_proof("tenant-a", nullifier, proof_id_v2, stored_v2) == transfer.digest

    # Historical Format 1 (dac9a4d: core fields only, no recipient envelope or information_signature_digest)
    req_v1 = {k: v for k, v in req_v2.items() if k != "recipient_key_id"}
    proof_id_v1 = record_digest("clearproof/authorized-proof/v1", req_v1)
    stored_v1 = {k: v for k, v in stored_v2.items() if k not in ("recipient_key_id", "recipient_envelope")}
    assert validate_retained_authorized_proof("tenant-a", nullifier, proof_id_v1, stored_v1) == transfer.digest

    # Half-formed envelope record (information_signature_digest without recipient_envelope) is rejected
    bad_half = {k: v for k, v in stored.items() if k != "recipient_envelope"}
    with pytest.raises(ValueError, match="missing required fields"):
        validate_retained_authorized_proof("tenant-a", nullifier, proof_id, bad_half)

    # Wrong nullifier -> binding mismatch
    with pytest.raises(ValueError, match="binding mismatch"):
        validate_retained_authorized_proof("tenant-a", format(43, "064x"), proof_id, stored)
    # Wrong proof_id -> binding mismatch
    with pytest.raises(ValueError, match="binding mismatch"):
        validate_retained_authorized_proof("tenant-a", nullifier, "99" * 32, stored)


@pytest.mark.asyncio
async def test_authorization_backfill_route_and_incomplete_index_503():
    principal = Principal(
        tenant_id="tenant-a",
        actor_id="admin-a",
        roles=(
            "tenant:admin",
            "proof:consume",
            "proof:generate",
            "proof:inspect",
            "policy:read",
            "evidence:decrypt",
        ),
    )
    app = FastAPI()
    app.include_router(auth_route.router)
    app.dependency_overrides[TenantPrincipalDependency] = lambda: principal
    app.dependency_overrides[JWTAuthDependency] = lambda: {"sub": principal.actor_id, "tenant_id": principal.tenant_id}
    app.state.db = SimpleNamespace(is_ready=True)
    app.state.record_cipher = RecordCipher(KeyRing(KeyVersion("k1", b"a" * 32, 0)))

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        # Query params rejected
        resp = await client.post("/pilot/proof/backfill-consumptions?limit=1", json={})
        assert resp.status_code == 422

        # Invalid body rejected
        resp = await client.post("/pilot/proof/backfill-consumptions", content=b"{bad json")
        assert resp.status_code == 422

        # DB unavailable -> 503
        app.state.db = SimpleNamespace(is_ready=False)
        resp = await client.post("/pilot/proof/backfill-consumptions", json={})
        assert resp.status_code == 503
        app.state.db = SimpleNamespace(is_ready=True)

        # Happy path -> 200
        with patch.object(
            TransferConsumptionBackfillService,
            "backfill_page",
            AsyncMock(return_value={"validated_records": 2, "next_cursor": None, "index_complete": True}),
        ):
            resp = await client.post("/pilot/proof/backfill-consumptions", json={"limit": 10})
            assert resp.status_code == 200
            assert resp.json() == {"validated_records": 2, "next_cursor": None, "index_complete": True}

        # Pre-upgrade duplicate transfer -> 409
        with patch.object(
            TransferConsumptionBackfillService,
            "backfill_page",
            AsyncMock(side_effect=ReplayConflict("duplicate")),
        ):
            resp = await client.post("/pilot/proof/backfill-consumptions", json={})
            assert resp.status_code == 409

        # Integrity / storage error -> 503
        with patch.object(
            TransferConsumptionBackfillService,
            "backfill_page",
            AsyncMock(side_effect=RecordConflict("corrupt")),
        ):
            resp = await client.post("/pilot/proof/backfill-consumptions", json={})
            assert resp.status_code == 503

        # /pilot/proof/authorize maps TransferConsumptionIndexIncomplete -> 503
        fake_service = MagicMock()
        fake_service.authorize = AsyncMock(side_effect=TransferConsumptionIndexIncomplete("backfill required"))
        fake_target = SimpleNamespace(
            fact_trust=MagicMock(spec=auth_route.FactTrustStore),
            information_trust=MagicMock(spec=auth_route.InformationTrustStore),
            decision_signer=MagicMock(spec=auth_route.DecisionSigner),
            recipient_trust=MagicMock(spec=auth_route.RecipientTrustStore),
            information=MagicMock(spec=auth_route.SealedAuthorizationInformation),
            recipient_key_id="aa" * 32,
            verifier=SimpleNamespace(
                artifacts=SimpleNamespace(manifest=SimpleNamespace(assurance="development-unapproved"))
            ),
        )
        fake_target.information.open.return_value = (b"pii", MagicMock())
        fake_body = SimpleNamespace(
            target_id="target-1",
            credential_id="bb" * 32,
            fact_ids=(),
            idempotency_key="idem-1",
        )
        with patch.object(
            auth_route,
            "prepare_inspection",
            AsyncMock(return_value=(fake_service, fake_target, fake_body, b"proof", ["1"] * 9)),
        ):
            resp = await client.post("/pilot/proof/authorize", json={})
            assert resp.status_code == 503
            assert "backfill" in resp.json()["detail"]

    # Service limit validation
    svc = TransferConsumptionBackfillService(SimpleNamespace(), app.state.record_cipher, principal)
    with pytest.raises(ValueError, match="Invalid transfer consumption backfill page"):
        await svc.backfill_page(limit=0)


@pytest.mark.asyncio
async def test_legacy_quorum_head_validation_and_status_fallback():
    keys = [Ed25519PrivateKey.generate() for _ in range(3)]
    authorities = tuple(
        RootAuthority(
            tenant_id="vasp-a",
            chain_id=11155111,
            registry_address="0x" + "1" * 40,
            kinds=("sanctions-root",),
            public_key=k.public_key().public_bytes_raw().hex(),
            not_before=900,
            not_after=3000,
        )
        for k in keys
    )
    policy = RootQuorumPolicy(
        tenant_id="vasp-a",
        chain_id=11155111,
        registry_address="0x" + "1" * 40,
        kind="sanctions-root",
        threshold=2,
        max_staleness_seconds=600,
        authorities=authorities,
    )
    snap1 = RootSnapshot(
        tenant_id="vasp-a",
        chain_id=11155111,
        registry_address="0x" + "1" * 40,
        kind="sanctions-root",
        revision=1,
        root="111",
        tree_depth=20,
        source_digest="a" * 64,
        issued_at=1000,
        expires_at=2000,
        key_id=authorities[0].key_id,
    )
    snap2 = RootSnapshot(
        tenant_id="vasp-a",
        chain_id=11155111,
        registry_address="0x" + "1" * 40,
        kind="sanctions-root",
        revision=2,
        previous_digest=snap1.digest,
        root="222",
        tree_depth=20,
        source_digest="b" * 64,
        issued_at=1010,
        expires_at=2010,
        key_id=authorities[0].key_id,
    )
    snap3 = RootSnapshot(
        tenant_id="vasp-a",
        chain_id=11155111,
        registry_address="0x" + "1" * 40,
        kind="sanctions-root",
        revision=3,
        previous_digest=snap2.digest,
        root="333",
        tree_depth=20,
        source_digest="c" * 64,
        issued_at=1020,
        expires_at=2020,
        key_id=authorities[0].key_id,
    )

    def bundle(snap):
        return QuorumAttestedRoot(
            snapshot=snap,
            attestations=tuple(sign_operator_attestation(snap, k, signed_at=snap.issued_at) for k in keys[:2]),
        )

    b2 = bundle(snap2)
    b3 = bundle(snap3)
    legacy_id = root_scope_id(snap2)
    canon_id = quorum_head_record_id(snap2)

    class _Tx:
        def __init__(self, rows):
            self.rows = rows

        async def read(self, kind, rid):
            item = self.rows.get((kind, rid))
            return RecordSnapshot(*item) if item else None

        async def record_ids(self, kind, *, after=None, limit=256):
            ids = sorted(rid for (k, rid) in self.rows if k == kind and (after is None or rid > after))
            return ids[:limit]

        async def adopt_quorum_head(self, rid, val, *, legacy_kind, legacy_record_id, revision):
            assert legacy_kind in ("sanctions-root", "issuer-root", "issuance-root")
            assert legacy_record_id
            self.rows[(QUORUM_HEAD_KIND, rid)] = (revision, val)
            return revision

        async def put(self, kind, rid, val, *, expected_revision=None):
            rev = (expected_revision or 0) + 1
            self.rows[(kind, rid)] = (rev, val)
            return rev

        async def append_worm_audit(self, **_kwargs):
            return {}

    # read_quorum_head ignores non-quorum SignedRootSnapshot in legacy slot
    signed_non_quorum = SignedRootSnapshot(
        snapshot=snap1,
        signature=keys[0].sign(snap1.signing_bytes()).hex(),
    )
    tx_non_q = _Tx({("sanctions-root", legacy_id): (1, signed_non_quorum.model_dump(mode="json"))})
    assert (await read_quorum_head(tx_non_q, snap1))[2] is None
    assert (await resolve_root_head(tx_non_q, signed_non_quorum))[2].revision == 1

    # Corrupt legacy quorum JSON raises RecordConflict on publish
    principal = Principal(
        tenant_id="vasp-a", actor_id="admin", roles=("tenant:admin", "evidence:read", "evidence:decrypt")
    )
    cipher = RecordCipher(KeyRing(KeyVersion("k1", b"a" * 32, 0)))

    class _FakeStore:
        def __init__(self, rows):
            self.rows = rows

        def transaction(self):
            tx = _Tx(self.rows)

            class _Ctx:
                async def __aenter__(self):
                    return tx

                async def __aexit__(self, *args):
                    return False

            return _Ctx()

        async def run_idempotent(self, _op, _key, _req, cb):
            return await cb(_Tx(self.rows))

    svc = QuorumRootService(SimpleNamespace(), cipher, principal, policy)
    svc._store = _FakeStore({("sanctions-root", legacy_id): (2, {"schema_version": "clearproof-root-quorum-v1"})})
    with pytest.raises(RecordConflict, match="Legacy quorum root record is invalid"):
        await svc.publish(QuorumPublishRequest(candidates=(b3,), idempotency_key="bad-legacy-json"), now=1025)

    # Legacy quorum record with mismatched storage revision raises RecordConflict
    svc._store = _FakeStore({("sanctions-root", legacy_id): (9, b2.model_dump(mode="json"))})
    with pytest.raises(RecordConflict, match="Legacy quorum root revision or scope differs"):
        await svc.publish(QuorumPublishRequest(candidates=(b3,), idempotency_key="bad-legacy-rev"), now=1025)

    # Valid legacy rev 2 -> quorum_status shows legacy head, skips non-quorum and other-chain legacy rows,
    # and deduplicates once rev 3 is published into canonical root-quorum.
    other_chain_snap = snap2.model_copy(update={"chain_id": 1})
    status_rows = {
        ("sanctions-root", legacy_id): (2, b2.model_dump(mode="json")),
        ("sanctions-root", "0" * 64): (1, signed_non_quorum.model_dump(mode="json")),
        ("sanctions-root", "1" * 64): (2, bundle(other_chain_snap).model_dump(mode="json")),
    }
    app = FastAPI()
    app.include_router(quorum_route.router)
    app.dependency_overrides[TenantPrincipalDependency] = lambda: principal
    app.dependency_overrides[JWTAuthDependency] = lambda: {"sub": principal.actor_id, "tenant_id": principal.tenant_id}
    app.state.db = SimpleNamespace(is_ready=True)
    app.state.record_cipher = cipher
    app.state.root_quorum_policies = {("vasp-a", "sanctions-root"): policy}
    client = TestClient(app)

    with patch.object(quorum_route, "PilotStore", return_value=_FakeStore(status_rows)):
        st_before = client.get("/pilot/roots/quorum-status")
        assert st_before.status_code == 200
        heads_before = st_before.json()["policies"][0]["heads"]
        assert len(heads_before) == 1
        assert heads_before[0]["revision"] == 2
        assert heads_before[0]["root"] == "222"

    # Publish rev 3 -> adopts canonical root-quorum at revision 3
    svc._store = _FakeStore(status_rows)
    res3 = await svc.publish(QuorumPublishRequest(candidates=(b3,), idempotency_key="adopt-rev3"), now=1025)
    assert res3["revision"] == 3
    assert (QUORUM_HEAD_KIND, canon_id) in status_rows
    assert status_rows[(QUORUM_HEAD_KIND, canon_id)][0] == 3

    # Status now deduplicates legacy rev 2 and shows ONLY rev 3
    with patch.object(quorum_route, "PilotStore", return_value=_FakeStore(status_rows)):
        st_after = client.get("/pilot/roots/quorum-status")
        assert st_after.status_code == 200
        heads_after = st_after.json()["policies"][0]["heads"]
        assert len(heads_after) == 1
        assert heads_after[0]["revision"] == 3
        assert heads_after[0]["root"] == "333"

    # Even when canonical root-quorum scan is truncated past canon_id, exact-key lookup
    # prevents superseded legacy rev 2 from ever reappearing in quorum-status!
    trunc_rows = dict(status_rows)
    for i in range(260):
        trunc_rows[(QUORUM_HEAD_KIND, f"{i:064x}")] = (
            1,
            {"snapshot": {"kind": "issuer-root", "chain_id": 1, "registry_address": "0x" + "2" * 40, "root": "1"}},
        )
    with (
        patch.object(quorum_route, "_MAX_STATUS_PAGES", 1),
        patch.object(quorum_route, "PilotStore", return_value=_FakeStore(trunc_rows)),
    ):
        st_trunc = client.get("/pilot/roots/quorum-status")
        assert st_trunc.status_code == 200
        assert st_trunc.json()["truncated"] is True
        heads_trunc = st_trunc.json()["policies"][0]["heads"]
        assert all(h["revision"] != 2 for h in heads_trunc)
