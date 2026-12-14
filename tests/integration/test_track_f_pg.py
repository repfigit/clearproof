"""PostgreSQL integration tests for Track F peer-audit remediations (W3-#5, W3-#7, W3-#8, W3-#14, W1-#12)."""

from __future__ import annotations

import os
import time

import pytest
from psycopg.errors import CheckViolation

from src.auth.principal import Principal
from src.services.proof_jobs import ProofJobService, RetainedProvingInput
from src.services.transfer_session import CreateTransferSessionRequest, TransferSessionService
from src.services.trust_profile import OperatorRuntime, TrustProfileService, TrustProfileUpsertRequest
from src.storage.api_state import PostgresRateLimitStore
from src.storage.database import Database
from src.storage.key_provider import KeyProviderUnavailableError
from src.storage.keyring import KeyRing, KeyVersion
from src.storage.pilot import PilotStore
from src.storage.pilot_cipher import RecordCipher
from src.storage.proof_jobs import _CLAIM_SCAN_BATCH, ProofJobQueue
from tests.integration.test_publication_journal import seed as seed_publication
from tests.unit.test_dynamic_runtime import _build_fixture, _fake_prover, _fake_sanctions, _fake_verifier

pytestmark = pytest.mark.skipif(not os.environ.get("DATABASE_URL"), reason="DATABASE_URL required")


def _cipher() -> RecordCipher:
    return RecordCipher(KeyRing(KeyVersion("v1", bytes.fromhex("77" * 32), 0)))


def _proving_principal(tenant_id: str = "t-track-f") -> Principal:
    return Principal(
        tenant_id=tenant_id,
        actor_id="prover-1",
        roles=("proof:generate", "policy:read", "evidence:decrypt"),
        issuer_dids=("did:web:issuer.example",),
    )


def _admin_principal(tenant_id: str = "t-track-f") -> Principal:
    return Principal(
        tenant_id=tenant_id,
        actor_id="admin-1",
        roles=(
            "tenant:admin",
            "credential:issue",
            "proof:generate",
            "proof:inspect",
            "policy:read",
            "evidence:decrypt",
            "events:ingest",
        ),
        issuer_dids=("did:web:issuer.example",),
    )


@pytest.fixture
async def db():
    database = Database(pool_min=1, pool_max=4)
    await database.connect()
    try:
        yield database
    finally:
        await database.close()


# ---------------------------------------------------------------------------
# W3-#5: Rolling-update claim skipping, >batch pagination, sync/async can_claim,
# and KMS deferral inside can_claim
# ---------------------------------------------------------------------------


async def test_w3_5_rolling_update_claim_skips_incompatible_jobs_and_paginates_batches(db):
    cipher = _cipher()
    queue = ProofJobQueue(db, cipher)
    principal = _proving_principal("t-rollout")
    now = int(time.time())

    # Enqueue 34 incompatible v2 jobs followed by 1 compatible v1 job (spans > _CLAIM_SCAN_BATCH=32).
    # Increase queue limits temporarily to allow 35 queued jobs for one tenant.
    await queue.configure(max_concurrent=1, max_pending=256, max_tenant_pending=64)
    v2_ids = []
    for i in range(_CLAIM_SCAN_BATCH + 2):
        req = RetainedProvingInput(
            target_id="target-v2",
            credential_id=f"cred-{i}",
            holder_secret="99",
            configuration_digest="2" * 64,
        ).model_dump(mode="json")
        snap = await queue.enqueue(principal, f"idem-v2-{i}", req, expires_at=now + 300)
        v2_ids.append(snap.job_id)

    v1_req = RetainedProvingInput(
        target_id="target-v1",
        credential_id="cred-v1",
        holder_secret="99",
        configuration_digest="1" * 64,
    ).model_dump(mode="json")
    v1_job = await queue.enqueue(principal, "idem-v1", v1_req, expires_at=now + 300)

    # Stale worker only understands target-v1: skips all 34 v2 jobs without burning attempts and claims v1!
    claim = await queue.claim(can_claim=lambda snap, _conn: snap.request["target_id"] == "target-v1")
    assert claim is not None
    assert claim.snapshot.job_id == v1_job.job_id
    assert claim.snapshot.attempts == 1
    await queue.finish(claim, result={"proof_json": "{}", "public_signals": [], "assurance": "dev"})

    # Every v2 job remains untouched (queued, attempts == 0).
    first_v2 = await queue.read(principal, v2_ids[0])
    assert first_v2.status == "queued" and first_v2.attempts == 0

    # When NO queued job matches this worker across multiple batches, claim returns None cleanly.
    assert await queue.claim(can_claim=lambda _snap, _conn: False) is None

    # Scan-budget cursor prevents starvation WITHOUT ever skipping an unevaluated candidate:
    # 1. If opening the first candidate exhausts scan_budget_seconds (e.g. slow unwrap), we still
    # evaluate can_claim on the already-unwrapped snapshot: incompatible candidates advance cursor_out
    # cleanly without spurious deferral, and eligible head candidates are still claimed.
    v3_req = RetainedProvingInput(
        target_id="target-v3",
        credential_id="cred-v3",
        holder_secret="99",
        configuration_digest="3" * 64,
    ).model_dump(mode="json")
    v3_job = await queue.enqueue(principal, "idem-v3", v3_req, expires_at=now + 300)
    cursor_out: list = []
    assert (
        await queue.claim(
            can_claim=lambda snap, _conn: snap.request["target_id"] == "target-v3",
            scan_budget_seconds=0.0,
            cursor_out=cursor_out,
        )
        is None
    )
    assert len(cursor_out) == 1

    # 1a. Slow unwrap on an ELIGIBLE head candidate still reaches can_claim and claims it (never stuck).
    head_claim = await queue.claim(
        can_claim=lambda snap, _conn: snap.job_id == cursor_out[0][2],
        scan_budget_seconds=0.0,
    )
    assert head_claim is not None and head_claim.snapshot.job_id == cursor_out[0][2]
    # While the global concurrency cap (max_concurrent=1) is saturated, claim() preserves after_cursor
    # into cursor_out instead of dropping a worker's scan progress.
    cap_preserved: list = []
    assert (
        await queue.claim(
            can_claim=lambda _s, _c: True,
            after_cursor=cursor_out[0],
            cursor_out=cap_preserved,
        )
        is None
    )
    assert cap_preserved == [cursor_out[0]]
    cap_empty: list = []
    assert await queue.claim(can_claim=lambda _s, _c: True, cursor_out=cap_empty) is None
    assert cap_empty == []
    await queue.finish(head_claim, result={"proof_json": "{}", "public_signals": [], "assurance": "dev"})

    # 1b. If budget expires AFTER a prior candidate was rejected (evaluated_count > 1) — either before
    # opening the next row or during its unwrap — cursor_out stays on the rejected row and the next
    # candidate is NOT deferred or skipped.
    orig_snapshot = queue._snapshot
    unwrap_calls = 0

    def _slow_second_unwrap(row):
        nonlocal unwrap_calls
        unwrap_calls += 1
        if unwrap_calls == 2:
            time.sleep(0.05)
        return orig_snapshot(row)

    queue._snapshot = _slow_second_unwrap
    try:
        second_cursor: list = []
        assert (
            await queue.claim(
                can_claim=lambda _s, _c: False,
                scan_budget_seconds=0.03,
                cursor_out=second_cursor,
            )
            is None
        )
        assert len(second_cursor) == 1
    finally:
        queue._snapshot = orig_snapshot

    # 2. If a row is definitively rejected and budget expires right after, top-of-loop guard stops cleanly
    # leaving cursor_out on the rejected row so the next candidate gets a fresh budget.
    def _reject_then_expire(snap, _conn):
        if snap.request["target_id"] != "target-v3":
            time.sleep(0.03)
            return False
        return True

    assert (
        await queue.claim(
            can_claim=_reject_then_expire,
            scan_budget_seconds=0.02,
            cursor_out=cursor_out,
        )
        is None
    )
    assert len(cursor_out) == 1
    # Resuming from the saved cursor finds v3 behind the rejected prefix without restarting at index 0.
    v3_claim = await queue.claim(
        can_claim=lambda snap, _conn: snap.request["target_id"] == "target-v3",
        after_cursor=cursor_out[0],
        cursor_out=cursor_out,
    )
    assert v3_claim is not None and v3_claim.snapshot.job_id == v3_job.job_id
    assert cursor_out == []
    await queue.finish(v3_claim, result={"proof_json": "{}", "public_signals": [], "assurance": "dev"})

    # 3. Slow async can_claim timing out on row #2 preserves cursor of rejected row #1 (never skips row #2).
    seen_ids: list[str] = []

    async def _reject_first_then_slow(snap, _conn):
        seen_ids.append(snap.job_id)
        if len(seen_ids) == 1:
            return False
        await __import__("asyncio").sleep(0.2)
        return True

    slow_cursor: list = []
    assert (
        await queue.claim(can_claim=_reject_first_then_slow, scan_budget_seconds=0.04, cursor_out=slow_cursor) is None
    )
    assert len(slow_cursor) == 1 and len(seen_ids) == 2
    assert slow_cursor[0][2] == seen_ids[0] and slow_cursor[0][2] != seen_ids[1]
    # Resuming from slow_cursor starts directly at row #2 (the previously timed-out row), never skipping it!
    resumed_ids: list[str] = []

    def _claim_resumed(snap, _conn):
        resumed_ids.append(snap.job_id)
        return True

    resumed_claim = await queue.claim(can_claim=_claim_resumed, after_cursor=slow_cursor[0], cursor_out=slow_cursor)
    assert resumed_claim is not None and resumed_claim.snapshot.job_id == seen_ids[1]
    assert resumed_ids == [seen_ids[1]] and slow_cursor == []
    await queue.finish(resumed_claim, result={"proof_json": "{}", "public_signals": [], "assurance": "dev"})

    # 4. A candidate that exhausts a FULL scan budget as the very first evaluated row is deferred (+5s)
    # without charging an attempt, allowing the next poll to claim healthy jobs behind it instead of starving!
    slow_head_ids: list[str] = []

    async def _slow_head_only(snap, _conn):
        if not slow_head_ids:
            slow_head_ids.append(snap.job_id)
            await __import__("asyncio").sleep(0.2)
            return False
        if snap.job_id == slow_head_ids[0]:
            await __import__("asyncio").sleep(0.2)
            return False
        return True

    assert await queue.claim(can_claim=_slow_head_only, scan_budget_seconds=0.04) is None
    assert len(slow_head_ids) == 1
    deferred_row = await queue.read(principal, slow_head_ids[0])
    assert deferred_row.status == "queued" and deferred_row.attempts == 0
    healthy_behind = await queue.claim(can_claim=_slow_head_only, scan_budget_seconds=0.5)
    assert healthy_behind is not None and healthy_behind.snapshot.job_id != slow_head_ids[0]
    await queue.finish(healthy_behind, result={"proof_json": "{}", "public_signals": [], "assurance": "dev"})

    # 4b. If an outer worker timeout cancels async can_claim on row #1 AFTER scan_deadline already elapsed
    # (e.g. slow unwrap left less than the 250ms grace window), the head job is still deferred (+5s, attempts==0);
    # whereas cancelling BEFORE scan_deadline (normal shutdown) propagates without deferring.
    cancelled_head_ids: list[str] = []

    async def _hang_forever(snap, _conn):
        cancelled_head_ids.append(snap.job_id)
        await __import__("asyncio").sleep(5.0)
        return False

    with pytest.raises(TimeoutError):
        async with __import__("asyncio").timeout(0.05):
            await queue.claim(can_claim=_hang_forever, scan_budget_seconds=0.0)
    assert len(cancelled_head_ids) == 1
    after_outer_timeout = await queue.read(principal, cancelled_head_ids[0])
    assert after_outer_timeout.status == "queued" and after_outer_timeout.attempts == 0
    # Next poll claims a healthy job behind the deferred cancelled head.
    healthy_after_cancel = await queue.claim(
        can_claim=lambda snap, _c: snap.job_id != cancelled_head_ids[0],
        scan_budget_seconds=0.5,
    )
    assert healthy_after_cancel is not None and healthy_after_cancel.snapshot.job_id != cancelled_head_ids[0]
    await queue.finish(healthy_after_cancel, result={"proof_json": "{}", "public_signals": [], "assurance": "dev"})

    # Cancellation while still within scan_budget_seconds propagates cleanly without deferral.
    with pytest.raises(TimeoutError):
        async with __import__("asyncio").timeout(0.05):
            await queue.claim(can_claim=_hang_forever, scan_budget_seconds=5.0)

    # Also cover without cursor_out.
    assert await queue.claim(can_claim=lambda _s, _c: (time.sleep(0.03), False)[1], scan_budget_seconds=0.02) is None

    # Transient KMS error inside can_claim defers the job cleanly without burning an attempt.
    kms_seen: list[str] = []

    async def kms_fail(snap, _conn):
        kms_seen.append(snap.job_id)
        raise KeyProviderUnavailableError("vault outage during session read")

    with pytest.raises(KeyProviderUnavailableError):
        await queue.claim(can_claim=kms_fail)
    assert len(kms_seen) == 1
    after_kms = await queue.read(principal, kms_seen[0])
    assert after_kms.status == "queued" and after_kms.attempts == 0


async def test_w3_5_and_w3_14_dynamic_session_claim_and_proving_without_proof_inspect_on_single_conn_pool():
    # Single-connection pool proves can_claim reuses the claim transaction's connection without deadlocking!
    database = Database(pool_min=1, pool_max=1)
    await database.connect()
    try:
        fix = _build_fixture(transfer_id="tx-track-f-dyn")
        profile = fix["profile"].model_copy(update={"profile_id": "prof-track-f"})
        tenant_id = profile.tenant_id
        cipher = _cipher()
        admin = fix["principal"]
        prover_only = Principal(
            tenant_id=tenant_id,
            actor_id="dyn-prover",
            roles=("proof:generate", "policy:read", "evidence:decrypt"),
            issuer_dids=(),
        )
        assert "proof:inspect" not in prover_only.roles

        await TrustProfileService(database, cipher, admin).upsert(TrustProfileUpsertRequest(profile=profile))
        session_req = CreateTransferSessionRequest(
            session_id="dyn-sess-track-f",
            profile_id=profile.profile_id,
            transfer=fix["transfer"],
            context=fix["context"],
            valuation_approval=fix["valuation_approval"],
            idempotency_key="sess-track-f-idem",
        )
        await TransferSessionService(database, cipher, prover_only).create(session_req, now=fix["now"])

        verifier = _fake_verifier()
        prover = _fake_prover(verifier)
        sanctions = _fake_sanctions(fix["profile"].sanctions.snapshot.root)
        runtime = OperatorRuntime(verifier=verifier, prover=prover, sanctions=sanctions)
        # Enqueue dynamic job using prover-only principal (NO proof:inspect!) — tests W3-#14 end-to-end!
        svc = ProofJobService(database, cipher, {}, runtimes={tenant_id: runtime})
        resolved = await svc.resolve_target(prover_only, "dyn-sess-track-f")
        req = RetainedProvingInput(
            target_id="dyn-sess-track-f",
            credential_id="cred-dyn-1",
            holder_secret="12345",
            configuration_digest=resolved.digest,
        ).model_dump(mode="json")
        job = await svc.queue.enqueue(prover_only, "dyn-job-idem", req, expires_at=int(time.time()) + 300)

        # Incompatible worker with wrong sanctions tree skips without burning an attempt (pool_max=1!).
        wrong_runtime = OperatorRuntime(verifier=verifier, prover=prover, sanctions=_fake_sanctions("999999"))
        wrong_svc = ProofJobService(database, cipher, {}, runtimes={tenant_id: wrong_runtime})
        assert await wrong_svc.queue.claim(can_claim=wrong_svc.can_claim) is None
        still_queued = await svc.queue.read(prover_only, job.job_id)
        assert still_queued.status == "queued" and still_queued.attempts == 0

        # Compatible worker claims AND completes through current_result() -> finish(conn=tx._conn)
        # on the single-connection pool (pool_max=1) without deadlocking!
        from contextlib import asynccontextmanager
        from unittest.mock import AsyncMock, patch

        from src.prover.pilot_prover import ProvingResult
        from src.services.proof_preparation import ProofPreparationService
        from src.storage.pilot import PilotStore

        claimed = await svc.queue.claim(can_claim=svc.can_claim)
        assert claimed is not None and claimed.snapshot.job_id == job.job_id
        prover.prove = AsyncMock(return_value=ProvingResult(proof=b"{}", public_signals=("1",) * 8))

        @asynccontextmanager
        async def _fake_current_result(self, credential_id, signals, *, now):
            async with PilotStore(database, cipher, prover_only).transaction() as tx:
                yield tx

        with (
            patch.object(
                ProofPreparationService,
                "prepare_witness",
                new=AsyncMock(
                    return_value={
                        k: "1"
                        for k in __import__("src.prover.pilot_compliance", fromlist=["PUBLIC_SIGNALS"]).PUBLIC_SIGNALS
                    }
                ),
            ),
            patch.object(ProofPreparationService, "current_result", new=_fake_current_result),
        ):
            status = await svc.execute(claimed)
        assert status == "completed"
    finally:
        await database.close()


# ---------------------------------------------------------------------------
# W3-#7: COLLATE "C" indexes and deterministic enrollment/event scans
# ---------------------------------------------------------------------------


async def test_w3_7_c_collation_indexes_exist_and_inventory_checks_succeed(db):
    cipher = _cipher()
    admin = _admin_principal("t-collation")
    store = PilotStore(db, cipher, admin)

    async with db.connection() as conn, conn.cursor() as cur:
        await cur.execute(
            """SELECT indexname FROM pg_indexes
            WHERE indexname IN (
                'pilot_records_tenant_kind_id_c_idx',
                'pilot_enrollment_index_tenant_scope_c_idx',
                'pilot_event_index_tenant_scope_c_idx',
                'pilot_consumptions_tenant_nullifier_c_idx'
            )"""
        )
        found = {row[0] for row in await cur.fetchall()}
    assert found == {
        "pilot_records_tenant_kind_id_c_idx",
        "pilot_enrollment_index_tenant_scope_c_idx",
        "pilot_event_index_tenant_scope_c_idx",
        "pilot_consumptions_tenant_nullifier_c_idx",
    }

    # Seed multiple scopes + credentials and verify check_enrollment_inventory & C-ordered pagination
    scopes = [f"{i:064x}" for i in (1, 10, 16, 255)]
    async with store.transaction() as tx:
        for idx, scope in enumerate(scopes):
            rec_id = f"{idx + 100:064x}"
            await tx.put("credential", rec_id, {"v": idx})
            await tx.index_enrollment(rec_id, scope)
        await tx.check_enrollment_inventory()
        page = await tx.enrollment_ids(scopes[0])
        assert len(page) == 1

        # Verify planner uses COLLATE "C" indexes on a REAL non-C (ICU en-US) PostgreSQL database!
        import uuid

        import psycopg
        from psycopg import sql

        # Preserve socket paths and connection options, including hostless PostgreSQL URIs.
        admin_url = psycopg.conninfo.make_conninfo(os.environ["DATABASE_URL"], dbname="postgres")
        icu_db_name = f"clearproof_icu_{uuid.uuid4().hex[:12]}"
        async with await psycopg.AsyncConnection.connect(admin_url, autocommit=True) as admin_conn:
            await admin_conn.execute(
                sql.SQL("CREATE DATABASE {} TEMPLATE template0 LOCALE_PROVIDER icu ICU_LOCALE 'en-US'").format(
                    sql.Identifier(icu_db_name)
                )
            )
        icu_url = psycopg.conninfo.make_conninfo(admin_url, dbname=icu_db_name)
        old_url = os.environ["DATABASE_URL"]
        os.environ["DATABASE_URL"] = icu_url
        icu_db = Database(pool_min=1, pool_max=2)
        try:
            await icu_db.connect()
            icu_store = PilotStore(icu_db, cipher, admin)
            async with icu_store.transaction() as itx:
                for idx, scope in enumerate(scopes):
                    rec_id = f"{idx + 100:064x}"
                    await itx.put("credential", rec_id, {"v": idx})
                    await itx.index_enrollment(rec_id, scope)
                    ev_id = f"{idx + 200:064x}"
                    await itx.put("event", ev_id, {"e": idx})
                    await itx.index_event(ev_id, scope, f"{idx + 300:064x}", 1)
                await itx.check_enrollment_inventory()
                assert len(await itx.enrollment_ids(scopes[0])) == 1
                assert len(await itx.event_ids(scopes[0])) == 1
                assert len(await itx.event_scopes(after=None, limit=10)) == len(scopes)

                await itx._conn.execute("SET LOCAL enable_seqscan = off")
                for query, params, expected_idx in (
                    (
                        'EXPLAIN SELECT DISTINCT record_id COLLATE "C" FROM pilot_records '
                        'WHERE tenant_id=%s AND kind=%s AND record_id COLLATE "C" > %s COLLATE "C" '
                        'ORDER BY record_id COLLATE "C" LIMIT 10',
                        (admin.tenant_id, "enrollment-inventory", ""),
                        "pilot_records_tenant_kind_id_c_idx",
                    ),
                    (
                        'EXPLAIN SELECT record_id COLLATE "C" FROM pilot_enrollment_index '
                        'WHERE tenant_id=%s AND scope_digest COLLATE "C" = %s COLLATE "C" '
                        'AND record_id COLLATE "C" > %s COLLATE "C" ORDER BY record_id COLLATE "C" LIMIT 10',
                        (admin.tenant_id, scopes[0], ""),
                        "pilot_enrollment_index_tenant_scope_c_idx",
                    ),
                    (
                        'EXPLAIN SELECT record_id COLLATE "C" FROM pilot_event_index '
                        'WHERE tenant_id=%s AND scope_digest COLLATE "C" = %s COLLATE "C" '
                        'ORDER BY record_id COLLATE "C" LIMIT 257',
                        (admin.tenant_id, scopes[0]),
                        "pilot_event_index_tenant_scope_c_idx",
                    ),
                ):
                    plan = "\n".join(row[0] for row in await (await itx._conn.execute(query, params)).fetchall())
                    assert expected_idx in plan, f"Expected {expected_idx} in plan:\n{plan}"
        finally:
            await icu_db.close()
            os.environ["DATABASE_URL"] = old_url
            async with await psycopg.AsyncConnection.connect(admin_url, autocommit=True) as admin_conn:
                await admin_conn.execute(
                    sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(icu_db_name))
                )


# ---------------------------------------------------------------------------
# W3-#8: Rolling-upgrade compatibility trigger for legacy broadcast_claimed writes
# ---------------------------------------------------------------------------


async def test_w3_8_legacy_broadcast_claimed_writer_compatibility_and_check_preservation(db):
    journal, account, transaction, binding = await seed_publication(db)
    raw = bytes(account.sign_transaction(transaction).raw_transaction)
    intent_id = await journal.reserve(binding, raw, now=1)

    # 1. Pre-v19 writer sets ONLY broadcast_claimed=true (omitting broadcast_attempts):
    # trigger promotes broadcast_attempts=1 so rolling migration does not fail.
    async with db.connection() as conn, conn.transaction():
        await conn.execute(
            "UPDATE pilot_publications SET broadcast_claimed=true WHERE tenant_id=%s AND intent_id=%s",
            (journal.store.tenant_id, intent_id),
        )
    inspected = await journal.inspect(intent_id)
    assert inspected["broadcast_claimed"] is True and inspected["broadcast_attempts"] == 1

    # 2. Illegal downgrade (broadcast_attempts=0 on already-claimed row) MUST still fail CHECK.
    with pytest.raises(CheckViolation):
        async with db.connection() as conn, conn.transaction():
            await conn.execute(
                "UPDATE pilot_publications SET broadcast_attempts=0 WHERE tenant_id=%s AND intent_id=%s",
                (journal.store.tenant_id, intent_id),
            )

    # 3. Illegal unclaim (broadcast_claimed=false while broadcast_attempts=1) MUST fail CHECK.
    with pytest.raises(CheckViolation):
        async with db.connection() as conn, conn.transaction():
            await conn.execute(
                "UPDATE pilot_publications SET broadcast_claimed=false WHERE tenant_id=%s AND intent_id=%s",
                (journal.store.tenant_id, intent_id),
            )

    # 3b. Simultaneous reset of BOTH broadcast_claimed=false AND broadcast_attempts=0 MUST fail trigger monotonicity.
    with pytest.raises(CheckViolation):
        async with db.connection() as conn, conn.transaction():
            await conn.execute(
                "UPDATE pilot_publications SET broadcast_claimed=false, broadcast_attempts=0 "
                "WHERE tenant_id=%s AND intent_id=%s",
                (journal.store.tenant_id, intent_id),
            )

    # 3c. Advancing to 2 attempts succeeds, then decreasing from 2 -> 1 MUST fail trigger monotonicity.
    async with db.connection() as conn, conn.transaction():
        await conn.execute(
            "UPDATE pilot_publications SET broadcast_attempts=2 WHERE tenant_id=%s AND intent_id=%s",
            (journal.store.tenant_id, intent_id),
        )
    with pytest.raises(CheckViolation):
        async with db.connection() as conn, conn.transaction():
            await conn.execute(
                "UPDATE pilot_publications SET broadcast_attempts=1 WHERE tenant_id=%s AND intent_id=%s",
                (journal.store.tenant_id, intent_id),
            )

    # 4. Pre-v19 INSERT with broadcast_claimed=true and omitted broadcast_attempts promotes to 1.
    async with db.connection() as conn, conn.transaction():
        row = await (
            await conn.execute(
                "SELECT key_id, content_tag, cipher_nonce, ciphertext, receipt_id, chain_id, sender, nonce "
                "FROM pilot_publications WHERE tenant_id=%s AND intent_id=%s",
                (journal.store.tenant_id, intent_id),
            )
        ).fetchone()
        legacy_intent = "ee" * 32
        await conn.execute(
            "INSERT INTO pilot_publications "
            "(tenant_id, intent_id, receipt_id, phase, chain_id, sender, nonce, broadcast_claimed, "
            "key_id, content_tag, cipher_nonce, ciphertext) "
            "VALUES (%s,%s,%s,'mirror',%s,%s,%s,true,%s,%s,%s,%s)",
            (
                journal.store.tenant_id,
                legacy_intent,
                row[4],
                row[5],
                row[6],
                row[7] + 1,
                row[0],
                row[1],
                row[2],
                row[3],
            ),
        )
        inserted = await (
            await conn.execute(
                "SELECT broadcast_claimed, broadcast_attempts "
                "FROM pilot_publications WHERE tenant_id=%s AND intent_id=%s",
                (journal.store.tenant_id, legacy_intent),
            )
        ).fetchone()
        assert inserted == (True, 1)


# ---------------------------------------------------------------------------
# W1-#12: PostgresRateLimitStore sheds overflow without evicting active counters
# ---------------------------------------------------------------------------


async def test_w1_12_pg_rate_limit_sheds_overflow_and_preserves_active_counters(db):
    store = PostgresRateLimitStore(db, cleanup_interval_writes=100, cleanup_batch_size=50)
    await store.clear()

    # Client 0 hits max_requests=2 in namespace SHED_NS (max_clients=2).
    assert (await store.check_and_increment("SHED_NS:c0", max_requests=2, window_seconds=60.0, max_clients=2)).allowed
    assert (await store.check_and_increment("SHED_NS:c0", max_requests=2, window_seconds=60.0, max_clients=2)).allowed
    c0_limited = await store.check_and_increment("SHED_NS:c0", max_requests=2, window_seconds=60.0, max_clients=2)
    assert not c0_limited.allowed and c0_limited.retry_after >= 1

    # Client 1 fills the 2nd active slot.
    assert (await store.check_and_increment("SHED_NS:c1", max_requests=2, window_seconds=60.0, max_clients=2)).allowed

    # Flood 10 distinct new clients: ALL are shed, and c0's counter is NEVER evicted/reset!
    for i in range(10):
        flood = await store.check_and_increment(
            f"SHED_NS:flood-{i}", max_requests=2, window_seconds=60.0, max_clients=2
        )
        assert not flood.allowed and flood.retry_after >= 1
    assert await store.count(bucket_namespace="SHED_NS") == 2

    # c0 is STILL rate-limited (counter was never reset by the flood).
    still_limited = await store.check_and_increment("SHED_NS:c0", max_requests=2, window_seconds=60.0, max_clients=2)
    assert not still_limited.allowed

    # Expire c0; admit c2; now active={c1, c2} fills max_clients=2. Stale expired row c0 cannot bypass max_clients!
    async with db.connection() as conn, conn.transaction():
        await conn.execute(
            "UPDATE api_rate_limit_buckets "
            "SET window_started_at = clock_timestamp() - INTERVAL '120 seconds', "
            "    window_expires_at = clock_timestamp() - INTERVAL '10 seconds' "
            "WHERE bucket_key = 'SHED_NS:c0'"
        )
    assert (await store.check_and_increment("SHED_NS:c2", max_requests=2, window_seconds=60.0, max_clients=2)).allowed
    c0_revive = await store.check_and_increment("SHED_NS:c0", max_requests=2, window_seconds=60.0, max_clients=2)
    assert not c0_revive.allowed and c0_revive.retry_after >= 1
    assert await store.cleanup(bucket_namespace="SHED_NS") == 1
    assert await store.count(bucket_namespace="SHED_NS") == 2

    # Concurrent first requests for the SAME new key filling the final slot MUST BOTH succeed
    # (locked recheck under namespace advisory lock increments the newly inserted row instead of 429ing).
    import asyncio

    race_ns = "RACE_FINAL_SLOT"
    assert (
        await store.check_and_increment(
            f"{race_ns}:slot-1", max_requests=5, window_seconds=60.0, max_clients=2, bucket_namespace=race_ns
        )
    ).allowed
    r1, r2 = await asyncio.gather(
        store.check_and_increment(
            f"{race_ns}:slot-2", max_requests=5, window_seconds=60.0, max_clients=2, bucket_namespace=race_ns
        ),
        store.check_and_increment(
            f"{race_ns}:slot-2", max_requests=5, window_seconds=60.0, max_clients=2, bucket_namespace=race_ns
        ),
    )
    assert r1.allowed and r2.allowed
    assert {r1.count, r2.count} == {1, 2}
    assert await store.count(bucket_namespace=race_ns) == 2
