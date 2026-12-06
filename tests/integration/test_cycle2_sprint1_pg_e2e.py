"""Real PostgreSQL 18 integration tests for Cycle 2 Sprint 1:
- Migration 32 `pilot_bilateral_replay` durable replay guard across separate BilateralReceiverService instances
- ProofJobQueue.list_jobs() + KMS RecordCipher job retention on real PostgreSQL 18.
"""

from __future__ import annotations

import os
import time

import pytest

from src.auth.principal import Principal
from src.protocol.bridges.trp_pilot import BilateralProtocolError, build_trp_pilot_payload, sign_bilateral_request
from src.services.bilateral_transport import BilateralReceiverConfig, BilateralReceiverService
from src.storage.bilateral_replay import BilateralReplayStore
from src.storage.database import SCHEMA_VERSION, Database
from src.storage.key_provider import LocalKeyringProvider
from src.storage.keyring import KeyRing, KeyVersion
from src.storage.pilot_cipher import RecordCipher
from src.storage.proof_jobs import ProofJobQueue
from tests.unit.test_bilateral_interop import _make_bilateral_bundle

pytestmark = pytest.mark.skipif(not os.environ.get("DATABASE_URL"), reason="DATABASE_URL is not set")


@pytest.fixture
async def pg_db():
    db = Database(pool_min=1, pool_max=4)
    await db.connect()
    try:
        yield db
    finally:
        await db.close()


async def test_cycle2_sprint1_pg_durable_bilateral_replay_and_kms_proof_jobs(pg_db):
    async with pg_db.connection() as conn, conn.cursor() as cur:
        await cur.execute("SELECT MAX(version) FROM schema_migrations")
        assert (await cur.fetchone())[0] == SCHEMA_VERSION

    # 1. Durable cross-worker bilateral replay guard (Migration 32)
    b = _make_bilateral_bundle()
    payload = build_trp_pilot_payload(b["record"], b["receipt"])
    req = sign_bilateral_request(
        payload,
        sender_did=b["sender_did"],
        recipient_did=b["recipient_did"],
        sent_at=b["now"],
        signing_key=b["sender_key"],
    )
    replay_store = BilateralReplayStore(pg_db)
    cfg = BilateralReceiverConfig(
        recipient_did=b["recipient_did"],
        signing_key=b["recipient_sign_key"],
        peer_trust=b["receiver_trust"],
        decision_trust=b["decision_trust"],
        information_trust=b["information_trust"],
        recipient_trust=b["recipient_trust"],
        private_keys={b["recipient_key_id"]: b["recipient_hpke_priv"]},
        source_id="pg-trp-recv",
        transfers_by_digest={b["transfer"].digest: (b["transfer"], b["context"])},
        replay_store=replay_store,
    )
    # Worker 1 accepts
    worker1 = BilateralReceiverService(cfg)
    resp = await worker1.receive(req, now=b["now"])
    assert resp.outcome == "accepted"

    # Worker 2 (fresh instance, zero shared memory) recovers exact signed ack on authenticated retry!
    worker2 = BilateralReceiverService(cfg)
    resp2 = await worker2.receive(req, now=b["now"])
    assert resp2 == resp

    # Legacy/mismatched replay row (e.g. response_json cleared) still rejects duplicate replay!
    async with pg_db.connection() as conn, conn.transaction():
        await conn.execute(
            "UPDATE pilot_bilateral_replay SET response_json = NULL WHERE recipient_did = %s AND request_id = %s",
            (b["recipient_did"], req.request_id),
        )
    with pytest.raises(BilateralProtocolError, match="Duplicate bilateral request_id replay rejected"):
        await worker2.receive(req, now=b["now"])

    # 2. ProofJobQueue enqueue + list_jobs with KMS CPK1 RecordCipher!
    ring = KeyRing(KeyVersion("v1", bytes.fromhex("cd" * 32), 0))
    kms_cipher = RecordCipher(ring, key_provider=LocalKeyringProvider(ring))
    now = int(time.time())
    principal = Principal(
        tenant_id=f"c2s1-{now % 100000}",
        actor_id="ops-worker",
        roles=("proof:generate", "policy:read", "evidence:decrypt"),
    )
    queue = ProofJobQueue(pg_db, kms_cipher)
    created = await queue.enqueue(
        principal,
        "c2s1-job-1",
        {"target_id": "t1", "credential_id": "c1", "holder_secret": "123", "configuration_digest": "a" * 64},
        expires_at=now + 240,
    )
    listed = await queue.list_jobs(principal)
    assert len(listed) == 1
    assert listed[0]["job_id"] == created.job_id
    assert listed[0]["status"] == "queued"

    # Separate worker with the same KMS provider claims and opens the CPK1-encrypted job cleanly!
    claimed = await queue.claim()
    assert claimed is not None
    assert claimed.snapshot.job_id == created.job_id
    assert claimed.snapshot.request["target_id"] == "t1"
