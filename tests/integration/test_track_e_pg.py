"""Real PostgreSQL 18 integration tests for Track E (W2-#6, W2-#7, W2-#12, W2-#13)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from types import SimpleNamespace

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from eth_account import Account
from web3 import Web3
from web3.exceptions import TransactionNotFound

from src.adapters.custody_webhook import CustodyWebhookBinding, CustodyWebhookVerifier
from src.adapters.fireblocks import FireblocksBinding, FireblocksVerifier
from src.auth.principal import Principal
from src.chain.publication_reconciliation import PublicationChainPolicy, PublicationReconciler
from src.protocol.canonical import record_digest
from src.protocol.root_quorum import (
    QuorumAttestedRoot,
    QuorumDisagreementError,
    RootQuorumPolicy,
    sign_operator_attestation,
)
from src.protocol.root_snapshot import RootAuthority, RootSnapshot
from src.reconciliation.events import TransferScope
from src.services.event_ingestion import EventAuthority, EventIngestionService
from src.services.fireblocks_intake import FireblocksIntake
from src.services.publication_recovery import PublicationRecoveryService
from src.services.quorum_roots import QUORUM_HALT_KIND, QuorumPublishRequest, QuorumRootService
from src.storage.database import Database
from src.storage.key_provider import KeyProviderUnavailableError, LocalKeyringProvider
from src.storage.keyring import KeyRing, KeyVersion
from src.storage.pilot import PilotStore, RecordConflict
from src.storage.pilot_cipher import RecordCipher
from src.storage.proof_jobs import LeaseLost, ProofJobQueue
from src.storage.publication_history import PublicationHistory, PublicationObservation
from src.storage.publication_journal import PublicationBinding, PublicationJournal
from tests.unit.test_audit_kms_quorum_custody import _cipher
from tests.unit.test_fireblocks import FIXTURE as FIREBLOCKS_FIXTURE
from tests.unit.test_fireblocks import NOW as FIREBLOCKS_NOW
from tests.unit.test_fireblocks import sign as sign_fireblocks

pytestmark = pytest.mark.skipif(not os.environ.get("DATABASE_URL"), reason="DATABASE_URL is not set")


@pytest.fixture
async def pg_db():
    db = Database(pool_min=1, pool_max=8)
    await db.connect()
    async with db.connection() as conn, conn.transaction():
        await conn.execute(
            "TRUNCATE pilot_publication_observations, pilot_publications, pilot_event_index, "
            "pilot_transfer_consumptions, pilot_consumptions, pilot_records, proof_jobs RESTART IDENTITY CASCADE"
        )
    try:
        yield db
    finally:
        await db.close()


# ---------------------------------------------------------------------------
# W2-#6 & W2-#7: ProofJobStore KMS outage rollback & post-lock finish/heartbeat clock
# ---------------------------------------------------------------------------


async def test_w2_6_and_w2_7_proof_jobs_kms_outage_and_post_lock_clock(pg_db, monkeypatch):
    ring = KeyRing(KeyVersion("v1", bytes([9]) * 32, activated_at=1000))
    fail_unwrap = False

    class _FlakyKP(LocalKeyringProvider):
        def unwrap_dek(self, wrapped, *, aad: bytes):
            if fail_unwrap:
                raise KeyProviderUnavailableError("vault outage")
            return super().unwrap_dek(wrapped, aad=aad)

    ciph = RecordCipher(ring, key_provider=_FlakyKP(ring))
    principal = Principal(
        tenant_id="tenant-e",
        actor_id="worker-1",
        roles=("proof:generate", "policy:read", "evidence:decrypt"),
    )
    now_box = [1788650000]
    store = ProofJobQueue(pg_db, ciph)

    async def _fake_clock(_cur):
        return now_box[0]

    monkeypatch.setattr(store, "_clock", _fake_clock)
    enqueued = await store.enqueue(principal, "job-k1", {"target_id": "t1"}, expires_at=now_box[0] + 120)

    # W2-#6: Transient KMS outage during claim() rolls back WITHOUT burning an attempt or quarantining
    fail_unwrap = True
    with pytest.raises(KeyProviderUnavailableError):
        await store.claim()
    fail_unwrap = False
    after_outage = await store.read(principal, enqueued.job_id)
    assert after_outage.status == "queued" and after_outage.attempts == 0

    # Next claim succeeds on attempt 1
    claim = await store.claim()
    assert claim is not None and claim.snapshot.job_id == enqueued.job_id and claim.snapshot.attempts == 1

    # W2-#7: Heartbeat and finish sample DB clock AFTER acquiring FOR UPDATE; expired lease fails closed
    assert await store.heartbeat(claim) == "proving"
    now_box[0] += 150  # past LEASE_SECONDS (30s) and job-k1 expires_at (+120s)
    with pytest.raises(LeaseLost):
        await store.heartbeat(claim)
    with pytest.raises(LeaseLost):
        await store.finish(claim, result={"ok": True})

    # W2-#7 Round 2: heartbeat() returns job_expired WITHOUT renewing lease_expires_at
    enq_exp = await store.enqueue(principal, "job-exp-hb", {"target_id": "t2"}, expires_at=now_box[0] + 20)
    claim_exp = await store.claim()
    assert claim_exp is not None and claim_exp.snapshot.job_id == enq_exp.job_id
    async with pg_db.connection() as conn:
        lease_before = (
            await (
                await conn.execute("SELECT lease_expires_at FROM proof_jobs WHERE job_id=%s", (enq_exp.job_id,))
            ).fetchone()
        )[0]
    now_box[0] += 25  # past expires_at (20s), still within LEASE_SECONDS (30s)
    assert await store.heartbeat(claim_exp) == "job_expired"
    async with pg_db.connection() as conn:
        lease_after = (
            await (
                await conn.execute("SELECT lease_expires_at FROM proof_jobs WHERE job_id=%s", (enq_exp.job_id,))
            ).fetchone()
        )[0]
    assert lease_after == lease_before
    await store.finish(claim_exp, error="job_expired", retryable=False)

    # W2-#7 Round 2: finish() re-samples DB clock AFTER cipher.seal(); clock advance during KMS wrap
    # downgrades expired job to failed/job_expired (not completed!) or raises LeaseLost if lease elapsed
    enq_seal_exp = await store.enqueue(principal, "job-seal-exp", {"target_id": "t3"}, expires_at=now_box[0] + 10)
    claim_seal_exp = await store.claim()
    assert claim_seal_exp is not None and claim_seal_exp.snapshot.job_id == enq_seal_exp.job_id
    orig_seal = ciph.seal
    seal_advance = [15]

    def _advancing_seal(*args, **kwargs):
        now_box[0] += seal_advance[0]
        return orig_seal(*args, **kwargs)

    monkeypatch.setattr(ciph, "seal", _advancing_seal)
    finished_exp = await store.finish(claim_seal_exp, result={"ok": True})
    assert finished_exp == "failed"
    assert (await store.read(principal, enq_seal_exp.job_id)).last_error == "job_expired"

    # Lease expires during KMS seal() -> raises LeaseLost even though lease was valid before seal()
    monkeypatch.setattr(ciph, "seal", orig_seal)
    enq_seal_lease = await store.enqueue(principal, "job-seal-lease", {"target_id": "t4"}, expires_at=now_box[0] + 120)
    claim_seal_lease = await store.claim()
    assert claim_seal_lease is not None and claim_seal_lease.snapshot.job_id == enq_seal_lease.job_id
    seal_advance[0] = 60  # > LEASE_SECONDS (30s)
    monkeypatch.setattr(ciph, "seal", _advancing_seal)
    with pytest.raises(LeaseLost):
        await store.finish(claim_seal_lease, result={"ok": True})
    monkeypatch.setattr(ciph, "seal", orig_seal)


# ---------------------------------------------------------------------------
# W2-#12: Audited abandonment of expired unbroadcast publication intents
# ---------------------------------------------------------------------------


async def test_w2_12_publication_journal_and_recovery_abandon_unbroadcast(pg_db):
    ciph = _cipher()
    principal = Principal(
        tenant_id="tenant-pub",
        actor_id="ops-1",
        roles=("tenant:admin", "evidence:decrypt", "proof:inspect", "proof:consume", "proof:generate", "policy:read"),
    )
    store = PilotStore(pg_db, ciph, principal)
    receipt_body = {
        "schema_version": "clearproof-local-authorization-v1",
        "tenant_id": principal.tenant_id,
        "proof_id": "aa" * 32,
        "nullifier": "bb" * 32,
        "outcome": "ALLOW",
        "expires_at": 1788650500,
    }
    receipt_id = record_digest("clearproof/local-authorization/v1", receipt_body)
    async with store.transaction() as tx:
        await tx.put("proof", "aa" * 32, {"schema_version": "clearproof-retained-proof-v1"})
        await tx.put("receipt", receipt_id, receipt_body)
        await tx.consume("bb" * 32, "aa" * 32, transfer_digest="cc" * 32)

    account = Account.create()
    registry = "0x" + "12" * 20
    tx_dict = {
        "type": 2,
        "chainId": 11155111,
        "nonce": 7,
        "to": Web3.to_checksum_address(registry),
        "value": 0,
        "gas": 100000,
        "maxFeePerGas": 2,
        "maxPriorityFeePerGas": 1,
        "data": b"\x12\x34",
    }
    raw1 = bytes(account.sign_transaction(tx_dict).raw_transaction)
    binding1 = PublicationBinding(
        receipt_id=receipt_id,
        statement_id="dd" * 32,
        phase="publish",
        chain_id=11155111,
        registry=registry,
        sender=account.address.lower(),
        calldata_digest=hashlib.sha256(b"\x12\x34").hexdigest(),
        plan_digest="ee" * 32,
        runtime_sha256="ff" * 32,
        expires_at=1788650100,
    )
    journal = PublicationJournal(pg_db, ciph, principal)
    history = PublicationHistory(journal)
    intent1 = await journal.reserve(binding1, raw1, now=1788650000)
    fake_obs_id = "11" * 32

    # Validation checks on abandon_unbroadcast and PublicationObservation nonce pair
    with pytest.raises(ValueError, match="observation ID"):
        await journal.abandon_unbroadcast(intent1, observation_id="not-hex")
    with pytest.raises(ValueError, match="printable ASCII"):
        await journal.abandon_unbroadcast(intent1, observation_id=fake_obs_id, reason="bad\nreason")
    with pytest.raises(ValueError, match="unavailable"):
        await journal.abandon_unbroadcast("00" * 32, observation_id=fake_obs_id)
    with pytest.raises(ValueError, match="latest retained publication observation"):
        await journal.abandon_unbroadcast(intent1, observation_id=fake_obs_id)

    base_obs = {
        "schema_version": "clearproof-publication-observation-v1",
        "intent_id": intent1,
        "transaction_hash": (await journal.inspect(intent1))["transaction_hash"],
        "phase": "publish",
        "anchor_number": 100,
        "anchor_hash": "aa" * 32,
        "block_tag": "latest",
        "minimum_confirmations": 1,
        "confirmations": 0,
        "execution": "not-established",
        "registry_effect": "not-established",
        "current_authorization": "not-evaluated",
        "resubmission": "not-authorized",
        "status": "not-found",
    }
    with pytest.raises(ValueError, match="both latest and pending counts"):
        PublicationObservation.model_validate({**base_obs, "sender_nonce_latest": 7})

    # Pre-expiry observation, missing nonce counts, pending observation, and stale observation all reject
    obs_pre = await history.append(
        intent1,
        {**base_obs, "sender_nonce_latest": 7, "sender_nonce_pending": 7},
        policy_digest="22" * 32,
        observed_at=1788650099,
    )
    with pytest.raises(RecordConflict, match="before its validity expires"):
        await journal.abandon_unbroadcast(intent1, observation_id=obs_pre["observation_id"])

    obs_no_nonce = await history.append(intent1, base_obs, policy_digest="22" * 32, observed_at=1788650150)
    with pytest.raises(RecordConflict, match="sender nonce counts"):
        await journal.abandon_unbroadcast(intent1, observation_id=obs_no_nonce["observation_id"])

    obs_pending_tx = await history.append(
        intent1, {**base_obs, "status": "pending"}, policy_digest="22" * 32, observed_at=1788650160
    )
    with pytest.raises(RecordConflict, match="not-found chain observation"):
        await journal.abandon_unbroadcast(intent1, observation_id=obs_pending_tx["observation_id"])
    with pytest.raises(ValueError, match="latest retained publication observation"):
        await journal.abandon_unbroadcast(intent1, observation_id=obs_pre["observation_id"])

    obs_used_nonce = await history.append(
        intent1,
        {**base_obs, "sender_nonce_latest": 8, "sender_nonce_pending": 8},
        policy_digest="22" * 32,
        observed_at=1788650170,
    )
    with pytest.raises(RecordConflict, match="already used or pending"):
        await journal.abandon_unbroadcast(intent1, observation_id=obs_used_nonce["observation_id"])

    obs_valid1 = await history.append(
        intent1,
        {**base_obs, "sender_nonce_latest": 7, "sender_nonce_pending": 7},
        policy_digest="22" * 32,
        observed_at=1788650200,
    )

    # Set up synthetic Web3 + PublicationRecoveryService
    chain_state = {
        "nonce_latest": 7,
        "nonce_pending": 7,
        "found": False,
        "latest_ts": 1788650195,
        "latest_num": 100,
        "flip_hash": False,
        "block_calls": 0,
    }
    code_bytes = b"\x60\x00"
    runtime_hash = hashlib.sha256(code_bytes).hexdigest()
    binding1_code = binding1.model_copy(update={"runtime_sha256": runtime_hash})
    # Reserve a fresh mirror intent with matching runtime_sha256 for recovery-service tests
    tx_dict_m = {**tx_dict, "nonce": 8}
    raw_m = bytes(account.sign_transaction(tx_dict_m).raw_transaction)
    binding_m = binding1_code.model_copy(update={"phase": "mirror"})
    intent_m = await journal.reserve(binding_m, raw_m, now=1788650000)

    class _FakeEth:
        @property
        async def chain_id(self):
            return 11155111

        async def get_block(self, tag):
            chain_state["block_calls"] += 1
            if tag == "latest":
                return {
                    "number": chain_state["latest_num"],
                    "timestamp": chain_state["latest_ts"],
                    "hash": b"\xaa" * 32,
                }
            bh = b"\xbb" * 32 if (chain_state["flip_hash"] and chain_state["block_calls"] >= 4) else b"\xaa" * 32
            return {"number": 100, "timestamp": 1788650195, "hash": bh}

        async def get_code(self, _addr, block_identifier=None):
            return code_bytes

        async def get_transaction_receipt(self, _h):
            raise TransactionNotFound("pending")

        async def get_transaction(self, tx_h):
            if not chain_state["found"]:
                raise TransactionNotFound("missing")
            return {
                "hash": tx_h,
                "from": account.address,
                "to": Web3.to_checksum_address(registry),
                "chainId": 11155111,
                "nonce": 8,
                "value": 0,
                "input": b"\x12\x34",
                "blockHash": None,
                "blockNumber": None,
            }

        def contract(self, address=None, abi=None):
            return SimpleNamespace(functions=SimpleNamespace())

        async def get_transaction_count(self, _sender, tag):
            return chain_state["nonce_pending"] if tag == "pending" else chain_state["nonce_latest"]

    policy = PublicationChainPolicy(
        chain_id=11155111,
        registry=registry,
        runtime_sha256=runtime_hash,
        block_tag="finalized",
        minimum_confirmations=1,
        max_block_age=300,
    )
    recovery = PublicationRecoveryService(PublicationReconciler(SimpleNamespace(eth=_FakeEth()), journal, policy))

    # Recovery rejects missing intent, pre-expiry, observed tx, stale/reorged latest head, and already-used nonce
    with pytest.raises(ValueError, match="unavailable"):
        await recovery.abandon_expired_unbroadcast("00" * 32, now=1788650200)
    with pytest.raises(RecordConflict, match="before its validity expires"):
        await recovery.abandon_expired_unbroadcast(intent_m, now=1788650050)
    chain_state["found"] = True
    with pytest.raises(RecordConflict, match="observed on-chain or pending"):
        await recovery.abandon_expired_unbroadcast(intent_m, now=1788650200)
    chain_state["found"] = False
    chain_state["latest_num"] = 99  # behind anchor 100
    with pytest.raises(ValueError, match="behind anchor"):
        await recovery.abandon_expired_unbroadcast(intent_m, now=1788650200)
    chain_state["latest_num"] = 100
    chain_state["block_calls"] = 0
    chain_state["flip_hash"] = True
    with pytest.raises(ValueError, match="changed during nonce check"):
        await recovery.abandon_expired_unbroadcast(intent_m, now=1788650200)
    chain_state["flip_hash"] = False
    chain_state["nonce_pending"] = 9
    with pytest.raises(RecordConflict, match="already used or pending"):
        await recovery.abandon_expired_unbroadcast(intent_m, now=1788650200)

    # Once unused on-chain, recovery observes absence, persists observation, and abandons cleanly (and idempotently)
    chain_state["nonce_pending"] = 8
    abandoned_m = await recovery.abandon_expired_unbroadcast(intent_m, now=1788650201, reason="expired_before_send")
    assert abandoned_m["status"] == "abandoned" and abandoned_m["abandoned_at"] == 1788650201
    assert abandoned_m["abandoned_observation_id"]
    assert await recovery.abandon_expired_unbroadcast(intent_m, now=1788650205) == abandoned_m
    assert (await journal.inspect(intent_m))["abandoned_observation_id"] == abandoned_m["abandoned_observation_id"]

    # Cannot re-reserve exact abandoned intent or broadcast an abandoned intent
    with pytest.raises(RecordConflict, match="previously abandoned"):
        await journal.reserve(binding_m, raw_m, now=1788650010)
    with pytest.raises(RecordConflict, match="abandoned"):
        await journal.broadcast_once(intent_m, revalidate=lambda _b: None, send_raw=lambda _r: None)

    # Freed (chain_id, sender, nonce=8) & (tenant, receipt, phase=mirror) accepts a fresh replacement intent!
    binding_m2 = binding_m.model_copy(update={"expires_at": 1788650400})
    intent_m2 = await journal.reserve(binding_m2, raw_m, now=1788650205)
    assert intent_m2 != intent_m

    # Direct abandon on intent1 works with its verified latest observation, while broadcast-claimed intent_m2 CANNOT
    assert (await journal.abandon_unbroadcast(intent1, observation_id=obs_valid1["observation_id"]))[
        "status"
    ] == "abandoned"

    async def _noop_reval(_b):
        return None

    async def _send_ok(raw_bytes):
        return Web3.keccak(raw_bytes)

    await journal.broadcast_once(intent_m2, revalidate=_noop_reval, send_raw=_send_ok)
    with pytest.raises(RecordConflict, match="already claimed for broadcast"):
        await journal.abandon_unbroadcast(intent_m2, observation_id=fake_obs_id)
    with pytest.raises(RecordConflict, match="already claimed for broadcast"):
        await recovery.abandon_expired_unbroadcast(intent_m2, now=1788650450)

    # Also cover TOCTOU race where intent is abandoned during revalidate() inside _broadcast()
    intent_race = await journal.reserve(
        binding1_code.model_copy(update={"phase": "publish", "expires_at": 1788650300}), raw1, now=1788650205
    )
    obs_race = await history.append(
        intent_race,
        {**base_obs, "intent_id": intent_race, "sender_nonce_latest": 7, "sender_nonce_pending": 7},
        policy_digest="22" * 32,
        observed_at=1788650301,
    )

    async def _abandon_mid_reval(_b):
        await journal.abandon_unbroadcast(intent_race, observation_id=obs_race["observation_id"])

    with pytest.raises(RecordConflict, match="abandoned"):
        await journal.broadcast_once(intent_race, revalidate=_abandon_mid_reval, send_raw=_send_ok)


# ---------------------------------------------------------------------------
# W2-#13 E2E on PostgreSQL: Re-signed custody retry & same-ms Fireblocks events
# ---------------------------------------------------------------------------


async def test_w2_13_pg_custody_retry_and_fireblocks_same_ms_ingestion(pg_db):
    ciph = _cipher()
    principal = Principal(
        tenant_id="tenant-a",
        actor_id="ingestor-1",
        roles=("events:ingest", "evidence:decrypt", "evidence:read"),
    )
    reg = "0x" + "12" * 20
    scope_cust = TransferScope(tenant_id="tenant-a", transfer_id="tx-cust-1", chain_id="1", registry_address=reg)
    scope_fb = TransferScope(tenant_id="tenant-a", transfer_id="transfer-a", chain_id="1", registry_address=reg)

    authorities = (
        EventAuthority(
            tenant_id="tenant-a",
            chain_id="1",
            registry_address=reg,
            source_id="bitgo-main",
            actors=("ingestor-1",),
            dimensions=("custody",),
            methods=("custody",),
            valid_from=1699990000,
            valid_until=1700100000,
        ),
        EventAuthority(
            tenant_id="tenant-a",
            chain_id="1",
            registry_address=reg,
            source_id="fireblocks-simulator",
            actors=("ingestor-1",),
            dimensions=("custody",),
            methods=("fireblocks",),
            valid_from=1699990000,
            valid_until=1700100000,
        ),
    )
    svc = EventIngestionService(pg_db, ciph, principal, authorities=authorities)

    # 1. Custody webhook re-signed with a newer delivery timestamp replays cleanly as duplicate=True
    secret = b"\x55" * 32
    c_ver = CustodyWebhookVerifier(scheme="hmac-sha256", key_bytes=secret)
    c_bind = CustodyWebhookBinding(
        provider="bitgo",
        provider_transfer_id="bt-1",
        asset_id="eip155:1/erc20:0x" + "aa" * 20,
        source_id="bitgo-main",
        scope=scope_cust,
    )
    c_raw = json.dumps(
        {
            "provider": "bitgo",
            "event_id": "evt-c1",
            "provider_transfer_id": "bt-1",
            "asset_id": c_bind.asset_id,
            "status": "COMPLETED",
            "sequence": 1,
            "occurred_at": 1700000000,
        }
    ).encode()
    sig1 = hmac.new(secret, b"clearproof/custody-webhook/v1\0" + b"1700000010\0" + c_raw, hashlib.sha256).hexdigest()
    sig2 = hmac.new(secret, b"clearproof/custody-webhook/v1\0" + b"1700000025\0" + c_raw, hashlib.sha256).hexdigest()
    ev1 = c_ver.verify(c_raw, signature_hex=sig1, timestamp=1700000010, binding=c_bind, now=1700000015)
    ev2 = c_ver.verify(c_raw, signature_hex=sig2, timestamp=1700000025, binding=c_bind, now=1700000030)
    r1 = await svc._ingest_with_evidence(ev1, now=1700000015, evidence=({"k": 1},), method="custody")
    r2 = await svc._ingest_with_evidence(ev2, now=1700000030, evidence=({"k": 2},), method="custody")
    assert r1["duplicate"] is False and r2["duplicate"] is True and r1["event_id"] == r2["event_id"]

    # 1b. Pre-upgrade legacy custody event (stored evidence_digest hashed volatile timestamp) replays as duplicate=True
    c_raw_leg = json.dumps(
        {
            "provider": "bitgo",
            "event_id": "evt-legacy-1",
            "provider_transfer_id": "bt-1",
            "asset_id": c_bind.asset_id,
            "status": "COMPLETED",
            "sequence": 2,
            "occurred_at": 1700000001,
        }
    ).encode()
    raw_sha = hashlib.sha256(c_raw_leg).hexdigest()
    sig_leg_1 = hmac.new(
        secret, b"clearproof/custody-webhook/v1\0" + b"1700000010\0" + c_raw_leg, hashlib.sha256
    ).hexdigest()
    sig_leg_2 = hmac.new(
        secret, b"clearproof/custody-webhook/v1\0" + b"1700000025\0" + c_raw_leg, hashlib.sha256
    ).hexdigest()
    ev_leg_new = c_ver.verify(c_raw_leg, signature_hex=sig_leg_2, timestamp=1700000025, binding=c_bind, now=1700000030)
    legacy_digest = record_digest(
        "clearproof/custody-webhook-evidence/v1",
        {"provider": "bitgo", "raw_sha256": raw_sha, "timestamp": 1700000010},
    )
    ev_leg_old = ev_leg_new.model_copy(update={"evidence_digest": legacy_digest})
    ev_doc_old = {
        "schema_version": "clearproof-custody-webhook-evidence-v1",
        "provider": "bitgo",
        "raw_sha256": raw_sha,
        "timestamp": 1700000010,
        "signature": sig_leg_1,
    }
    ev_doc_new = {
        "schema_version": "clearproof-custody-webhook-evidence-v1",
        "provider": "bitgo",
        "raw_sha256": raw_sha,
        "timestamp": 1700000025,
        "signature": sig_leg_2,
    }
    r_leg1 = await svc._ingest_with_evidence(ev_leg_old, now=1700000015, evidence=(ev_doc_old,), method="custody")
    r_leg2 = await svc._ingest_with_evidence(ev_leg_new, now=1700000030, evidence=(ev_doc_new,), method="custody")
    assert r_leg1["duplicate"] is False and r_leg2["duplicate"] is True and r_leg1["event_id"] == r_leg2["event_id"]
    # Altered payload or mismatched evidence on legacy custody event MUST still raise RecordConflict
    with pytest.raises(RecordConflict):
        await svc._ingest_with_evidence(
            ev_leg_new,
            now=1700000031,
            evidence=({**ev_doc_new, "raw_sha256": "ff" * 32},),
            method="custody",
        )
    with pytest.raises(RecordConflict):
        await svc._ingest_with_evidence(
            ev_leg_new.model_copy(update={"state": "failed"}),
            now=1700000031,
            evidence=(ev_doc_new,),
            method="custody",
        )
    # Non-custody evidence schema on existing custody event also rejects legacy retry fallback
    c_raw_leg2 = json.dumps(
        {
            "provider": "bitgo",
            "event_id": "evt-legacy-2",
            "provider_transfer_id": "bt-1",
            "asset_id": c_bind.asset_id,
            "status": "COMPLETED",
            "sequence": 3,
            "occurred_at": 1700000002,
        }
    ).encode()
    ev_leg2 = c_ver.verify(
        c_raw_leg2,
        signature_hex=hmac.new(
            secret, b"clearproof/custody-webhook/v1\0" + b"1700000010\0" + c_raw_leg2, hashlib.sha256
        ).hexdigest(),
        timestamp=1700000010,
        binding=c_bind,
        now=1700000015,
    )
    await svc._ingest_with_evidence(
        ev_leg2.model_copy(update={"evidence_digest": "ab" * 32}),
        now=1700000015,
        evidence=({"schema_version": "other"},),
        method="custody",
    )
    with pytest.raises(RecordConflict):
        await svc._ingest_with_evidence(
            ev_leg2, now=1700000030, evidence=({"schema_version": "other"},), method="custody"
        )

    # 2. Same-millisecond Fireblocks webhooks ingest cleanly without pilot_event_index conflict
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = {
        k: v
        for k, v in json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key())).items()
        if k in ("kty", "n", "e")
    }
    jwk.update(kid="synthetic-key", alg="RS512", use="sig")
    fb_ver = FireblocksVerifier(
        json.dumps({"keys": [jwk]}).encode(), valid_from=FIREBLOCKS_NOW - 100000, valid_until=FIREBLOCKS_NOW + 100000
    )
    fb_bind = FireblocksBinding(
        workspace_id="33333333-3333-4333-8333-333333333333",
        transaction_id="22222222-2222-4222-8222-222222222222",
        external_transaction_id="synthetic-transfer-a",
        provider_asset_id="USDC_ETH_TEST3",
        source_id="fireblocks-simulator",
        scope=scope_fb,
    )
    intake = FireblocksIntake(svc, fb_ver)
    base = json.loads(FIREBLOCKS_FIXTURE.read_bytes())
    for eid, etype, st in (
        ("fb-1", "transaction.created", "SUBMITTED"),
        ("fb-2", "transaction.status.updated", "BROADCASTING"),
        ("fb-3", "transaction.status.updated", "COMPLETED"),
    ):
        raw_fb = json.dumps({**base, "id": eid, "eventType": etype, "data": {**base["data"], "status": st}}).encode()
        res = await intake.ingest(raw_fb, sign_fireblocks(raw_fb, key), fb_bind, now_ms=FIREBLOCKS_NOW)
        assert res["duplicate"] is False
    inv = await svc.investigate(scope_fb, now=FIREBLOCKS_NOW // 1000)
    assert inv.states["custody"] == "completed" and len(inv.timeline) == 3
    q = await svc.queue({}, now=1700000035)
    assert q.scanned_transfers == 2


# ---------------------------------------------------------------------------
# W2-#8 E2E on PostgreSQL: Overlapping quorum halts preserve first conflict
# ---------------------------------------------------------------------------


async def test_w2_8_pg_overlapping_quorum_halts_preserve_first_conflict_for_resolution(pg_db, monkeypatch):
    from src.services import quorum_roots as qr_mod

    monkeypatch.setattr(qr_mod, "_PENDING_CONFLICT_PAGE_SIZE", 2)
    now = 1788650000
    reg = "0x" + "11" * 20
    keys = [Ed25519PrivateKey.generate() for _ in range(3)]
    auths = tuple(
        RootAuthority(
            public_key=k.public_key().public_bytes_raw().hex(),
            tenant_id="tenant-q",
            chain_id=11155111,
            registry_address=reg,
            kinds=("sanctions-root",),
            not_before=now,
            not_after=now + 7200,
        )
        for k in keys
    )
    policy = RootQuorumPolicy(
        tenant_id="tenant-q",
        chain_id=11155111,
        registry_address=reg,
        kind="sanctions-root",
        threshold=2,
        max_staleness_seconds=3600,
        authorities=auths,
    )

    def _bundle(root_val: str, signer_indices: tuple[int, int]) -> QuorumAttestedRoot:
        snap = RootSnapshot(
            tenant_id="tenant-q",
            chain_id=11155111,
            registry_address=reg,
            kind="sanctions-root",
            root=root_val,
            tree_depth=20,
            source_digest="aa" * 32,
            revision=1,
            issued_at=now,
            expires_at=now + 3600,
            key_id=auths[0].key_id,
        )
        return QuorumAttestedRoot(
            snapshot=snap,
            attestations=tuple(sign_operator_attestation(snap, keys[i], signed_at=now) for i in signer_indices),
        )

    b0 = _bundle("100", (0, 1))
    b1a, b1b = _bundle("101", (0, 1)), _bundle("102", (1, 2))
    b2a, b2b = _bundle("201", (0, 1)), _bundle("202", (1, 2))
    b_single_conflict = _bundle("303", (0, 2))

    principal = Principal(
        tenant_id="tenant-q",
        actor_id="admin-q",
        roles=("tenant:admin", "evidence:decrypt", "evidence:read"),
    )
    svc = QuorumRootService(pg_db, _cipher(), principal, policy)

    # First publish revision 1 cleanly so current head exists at revision 1
    await svc.publish(QuorumPublishRequest(candidates=(b0,), idempotency_key="head-r1"), now=now)

    # First multi-candidate conflict halts the scope
    with pytest.raises(QuorumDisagreementError):
        await svc.publish(QuorumPublishRequest(candidates=(b1a, b1b), idempotency_key="halt-1"), now=now + 1)

    # Second multi-candidate conflict arrives while already halted (overlapping b1a + new b2a/b2b)
    with pytest.raises(QuorumDisagreementError):
        await svc.publish(QuorumPublishRequest(candidates=(b1a, b2a, b2b), idempotency_key="halt-2"), now=now + 2)

    # Single-candidate same-revision head disagreement while ALREADY halted is ALSO recorded & resolved on clear_halt!
    with pytest.raises(QuorumDisagreementError):
        await svc.publish(QuorumPublishRequest(candidates=(b_single_conflict,), idempotency_key="halt-3"), now=now + 3)

    async with PilotStore(pg_db, _cipher(), principal).transaction() as tx:
        halt_rec = await tx.read(QUORUM_HALT_KIND, svc._halt_id())
    assert halt_rec is not None and halt_rec.value["halted"] is True
    assert set(halt_rec.value["conflicting_roots"]) == {"100", "101", "102", "201", "202", "303"}

    # Clear halt -> marks ALL conflicting digests (multi-candidate AND single-candidate head conflict) as resolved
    cleared = await svc.clear_halt(now=now + 4, reason="reviewed-all")
    assert cleared["status"] == "cleared"

    # Replaying EITHER the first conflict OR the single-candidate conflict raises RecordConflict and NEVER re-halts
    for cands, key_id in (((b1a, b1b), "replay-1"), ((b_single_conflict,), "replay-single")):
        with pytest.raises(RecordConflict, match="already resolved"):
            await svc.publish(QuorumPublishRequest(candidates=cands, idempotency_key=key_id), now=now + 5)
    async with PilotStore(pg_db, _cipher(), principal).transaction() as tx:
        after_rec = await tx.read(QUORUM_HALT_KIND, svc._halt_id())
    assert after_rec is not None and after_rec.value["halted"] is False

    # A subsequent conflict+clear exercises both already-cleared p_ records (pending=False) and r_ prefix termination
    b4a, b4b = _bundle("401", (0, 1)), _bundle("402", (1, 2))
    with pytest.raises(QuorumDisagreementError):
        await svc.publish(QuorumPublishRequest(candidates=(b4a, b4b), idempotency_key="halt-4"), now=now + 6)
    cleared2 = await svc.clear_halt(now=now + 7, reason="reviewed-second-round")
    assert cleared2["status"] == "cleared"
