"""Tenant-bound encrypted jobs, global admission and fenced worker leases.

Only queue metadata is plaintext. Requests, principals, secrets and results use
the existing versioned RecordCipher; neither plain fingerprints nor exceptions
retain private data. PostgreSQL's clock owns expiry and lease decisions.
"""

from __future__ import annotations

import asyncio
import hmac
import inspect
import secrets
import time
from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field, replace
from typing import Any

from psycopg.rows import dict_row

from src.auth.principal import Principal
from src.protocol.canonical import canonical_bytes
from src.storage.database import Database
from src.storage.pilot import _identifier
from src.storage.pilot_cipher import RecordCipher, RecordIntegrityError

LEASE_SECONDS = 30
_CLAIM_SCAN_BATCH = 32
_DEFAULT_CLAIM_SCAN_BUDGET_SECONDS = 3.5
ERRORS = frozenset(
    {
        "job_expired",
        "prover_failed",
        "current_state_rejected",
        "configuration_changed",
        "worker_interrupted",
        "retry_exhausted",
        "stored_input_rejected",
    }
)


class ProofJobError(ValueError):
    """Stable queue diagnostics; never inputs or database values."""


class LeaseLost(ProofJobError):
    pass


def authorize(principal: Principal):
    for role in ("proof:generate", "policy:read", "evidence:decrypt"):
        principal.require(role)


def job_identifier(value: str):
    import re

    if type(value) is not str or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ProofJobError("invalid_job_id")
    return value


@dataclass(frozen=True)
class JobSnapshot:
    job_id: str
    status: str
    attempts: int
    created_at: int
    expires_at: int
    last_error: str | None
    principal: Principal = field(repr=False)
    request: dict = field(repr=False)
    result: dict | None = field(repr=False)

    def metadata(self):
        return {
            key: getattr(self, key)
            for key in ("job_id", "status", "attempts", "created_at", "expires_at", "last_error")
        }


@dataclass(frozen=True)
class JobClaim:
    snapshot: JobSnapshot
    token: str = field(repr=False)


class ProofJobQueue:
    def __init__(self, db: Database, cipher: RecordCipher):
        self._db, self._cipher = db, cipher

    @asynccontextmanager
    async def _transaction(self, *, conn=None):
        if conn is not None:
            async with conn.transaction(), conn.cursor(row_factory=dict_row) as cur:
                yield cur
        else:
            async with (
                self._db.connection() as pooled,
                pooled.transaction(),
                pooled.cursor(row_factory=dict_row) as cur,
            ):
                yield cur

    async def _clock(self, cur):
        await cur.execute("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint AS now")
        return (await cur.fetchone())["now"]

    async def _control(self, cur):
        await cur.execute("SELECT * FROM proof_job_control WHERE singleton FOR UPDATE")
        return await cur.fetchone()

    async def _open(self, row, prefix):
        return await self._cipher.aopen(
            row["tenant_id"],
            "proof-job-" + prefix,
            row["job_id"],
            {
                "revision": 1,
                "key_id": row[prefix + "_key_id"],
                "content_tag": row[prefix + "_content_tag"],
                "nonce": row[prefix + "_nonce"],
                "ciphertext": row[prefix + "_ciphertext"],
            },
        )

    async def _snapshot(self, row, *, expected_expiry: int | None = None):
        value = await self._open(row, "request")
        try:
            principal = Principal.model_validate_json(canonical_bytes(value["principal"]))
            if principal.tenant_id != row["tenant_id"] or principal.actor_id != row["actor_id"]:
                raise ValueError("scope")
            request = value["input"]
            if type(request) is not dict or type(value["expiry_limit"]) is not int:
                raise ValueError("shape")
        except (KeyError, ValueError, TypeError):
            raise RecordIntegrityError("Stored job scope is inconsistent") from None
        if expected_expiry is not None and value["expiry_limit"] != expected_expiry:
            raise ProofJobError("job_idempotency_conflict")
        result = await self._open(row, "result") if row["result_ciphertext"] is not None else None
        return JobSnapshot(
            row["job_id"],
            row["status"],
            row["attempts"],
            row["created_at"],
            row["expires_at"],
            row["last_error"],
            principal,
            request,
            result,
        )

    async def _recover(self, cur, now):
        # Running cancellations retain their slot until a reaped acknowledgement
        # or an expired lease. Graceful failures requeue only after child cleanup.
        await cur.execute(
            """
            UPDATE proof_jobs SET status=CASE
                WHEN status='cancelling' THEN 'cancelled'
                WHEN expires_at<=%s OR attempts>=3 THEN 'failed' ELSE 'queued' END,
                last_error=CASE WHEN status='cancelling' THEN NULL
                    WHEN expires_at<=%s THEN 'job_expired' ELSE 'worker_interrupted' END,
                lease_token=NULL, lease_expires_at=NULL, available_at=%s
            WHERE status IN ('proving','cancelling') AND lease_expires_at<=%s
        """,
            (now, now, now, now),
        )
        await cur.execute(
            """
            UPDATE proof_jobs SET status='failed', last_error='job_expired'
            WHERE status='queued' AND expires_at<=%s
        """,
            (now,),
        )
        await cur.execute(
            "DELETE FROM proof_jobs WHERE retain_until<=%s AND status NOT IN ('proving','cancelling')", (now,)
        )

    async def _admit(self, cur, control, tenant):
        await cur.execute(
            """
            SELECT count(*) AS total, count(*) FILTER (WHERE tenant_id=%s) AS tenant
            FROM proof_jobs WHERE status IN ('queued','proving','cancelling')
        """,
            (tenant,),
        )
        counts = await cur.fetchone()
        if counts["total"] >= control["max_pending"] or counts["tenant"] >= control["max_tenant_pending"]:
            raise ProofJobError("proof_queue_full")

    async def enqueue(self, principal: Principal, key: str, request: dict, *, expires_at: int) -> JobSnapshot:
        authorize(principal)
        _identifier(key)
        try:
            encoded = canonical_bytes(request)
            if type(request) is not dict or len(encoded) > 16384 or type(expires_at) is not int:
                raise ValueError("shape")
        except (ValueError, TypeError, RecursionError):
            raise ProofJobError("invalid_job_request") from None
        async with self._transaction() as cur:
            control = await self._control(cur)
            now = await self._clock(cur)
            await self._recover(cur, now)
            await cur.execute(
                "SELECT * FROM proof_jobs WHERE tenant_id=%s AND idempotency_key=%s", (principal.tenant_id, key)
            )
            previous = await cur.fetchone()
            if previous:
                if previous["actor_id"] != principal.actor_id:
                    raise ProofJobError("job_idempotency_conflict")
                snapshot = await self._snapshot(previous, expected_expiry=expires_at)
                if not hmac.compare_digest(canonical_bytes(snapshot.request), encoded):
                    raise ProofJobError("job_idempotency_conflict")
                return snapshot
            if expires_at <= now:
                raise ProofJobError("invalid_job_expiry")
            # The target supplies an absolute upper bound. PostgreSQL owns the
            # admitted lifetime, so host clock skew can only shorten that bound.
            expiry_limit = expires_at
            expires_at = min(expiry_limit, now + 300)
            await self._admit(cur, control, principal.tenant_id)
            job = secrets.token_hex(32)
            seal = await self._cipher.aseal(
                principal.tenant_id,
                "proof-job-request",
                job,
                1,
                {"principal": principal.model_dump(mode="json"), "input": request, "expiry_limit": expiry_limit},
            )
            await cur.execute(
                """
                INSERT INTO proof_jobs(tenant_id,job_id,actor_id,idempotency_key,status,created_at,expires_at,
                    retain_until,available_at,request_key_id,request_content_tag,request_nonce,request_ciphertext)
                VALUES (%s,%s,%s,%s,'queued',%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *
            """,
                (
                    principal.tenant_id,
                    job,
                    principal.actor_id,
                    key,
                    now,
                    expires_at,
                    now + 86400,
                    now,
                    seal["key_id"],
                    seal["content_tag"],
                    seal["nonce"],
                    seal["ciphertext"],
                ),
            )
            return await self._snapshot(await cur.fetchone())

    async def read(self, principal: Principal, job_id: str) -> JobSnapshot:
        authorize(principal)
        job_identifier(job_id)
        async with self._transaction() as cur:
            now = await self._clock(cur)
            await cur.execute(
                """SELECT * FROM proof_jobs WHERE tenant_id=%s AND actor_id=%s AND job_id=%s
                AND retain_until>%s""",
                (principal.tenant_id, principal.actor_id, job_id, now),
            )
            row = await cur.fetchone()
            if row is None:
                raise ProofJobError("job_not_found")
            try:
                return await self._snapshot(row)
            except RecordIntegrityError:
                if row["status"] != "failed" or row["last_error"] != "stored_input_rejected":
                    raise
                # Public failure metadata contains no decrypted request or result.
                return JobSnapshot(
                    row["job_id"],
                    row["status"],
                    row["attempts"],
                    row["created_at"],
                    row["expires_at"],
                    row["last_error"],
                    principal,
                    {},
                    None,
                )

    async def _defer_kms_unavailable(
        self,
        tenant_id: str,
        job_id: str,
        *,
        expected_attempts: int,
        expected_available_at: int,
        delay_seconds: int = 35,
    ) -> None:
        """Commit a fenced post-failure deferral in its own bounded transaction even if caller timed out."""
        async with asyncio.timeout(5):
            async with self._transaction() as cur:
                post_now = await self._clock(cur)
                await cur.execute(
                    """UPDATE proof_jobs
                    SET available_at=GREATEST(%s::bigint, floor(extract(epoch FROM clock_timestamp()))::bigint) + %s
                    WHERE tenant_id=%s AND job_id=%s AND status='queued'
                      AND attempts=%s AND available_at=%s""",
                    (post_now, delay_seconds, tenant_id, job_id, expected_attempts, expected_available_at),
                )

    async def claim(
        self,
        *,
        can_claim: Callable[[JobSnapshot, Any], Awaitable[bool] | bool] | None = None,
        after_cursor: tuple[int, int, str] | None = None,
        scan_budget_seconds: float = _DEFAULT_CLAIM_SCAN_BUDGET_SECONDS,
        cursor_out: list[tuple[int, int, str]] | None = None,
    ) -> JobClaim | None:
        """Trusted worker operation; serialized global control prevents overclaiming."""
        from src.storage.key_provider import KeyProviderUnavailableError

        deferred_target: tuple[str, str, int, int, int] | None = None
        deferred_error: KeyProviderUnavailableError | None = None
        cancelled = False
        scan_deadline = time.monotonic() + scan_budget_seconds
        evaluated_count = 0
        if cursor_out is not None:
            cursor_out.clear()
        try:
            async with self._transaction() as cur:
                control = await self._control(cur)
                now = await self._clock(cur)
                await self._recover(cur, now)
                await cur.execute("SELECT count(*) AS count FROM proof_jobs WHERE status IN ('proving','cancelling')")
                if (await cur.fetchone())["count"] >= control["max_concurrent"]:
                    if cursor_out is not None and after_cursor is not None:
                        cursor_out[:] = [after_cursor]
                    return None
                cursor_key: tuple[int, int, str] | None = after_cursor
                while True:
                    if cursor_key is None:
                        await cur.execute(
                            """SELECT * FROM proof_jobs WHERE status='queued' AND available_at<=%s
                            AND expires_at>%s AND attempts<3
                            ORDER BY available_at,created_at,job_id FOR UPDATE SKIP LOCKED LIMIT %s""",
                            (now, now, _CLAIM_SCAN_BATCH),
                        )
                    else:
                        await cur.execute(
                            """SELECT * FROM proof_jobs WHERE status='queued' AND available_at<=%s
                            AND expires_at>%s AND attempts<3
                            AND (available_at, created_at, job_id) > (%s, %s, %s)
                            ORDER BY available_at,created_at,job_id FOR UPDATE SKIP LOCKED LIMIT %s""",
                            (now, now, cursor_key[0], cursor_key[1], cursor_key[2], _CLAIM_SCAN_BATCH),
                        )
                    rows = await cur.fetchall()
                    if not rows:
                        return None
                    for row in rows:
                        row_cursor = (row["available_at"], row["created_at"], row["job_id"])
                        if evaluated_count > 0 and time.monotonic() >= scan_deadline:
                            return None
                        evaluated_count += 1
                        # Decrypt while holding FOR UPDATE SKIP LOCKED before incrementing attempts:
                        # transient KeyProviderUnavailableError defers this job from the post-failure
                        # DB clock (strictly beyond the worker's 30s max backoff) without burning an
                        # attempt, while permanent RecordIntegrityError quarantines the job.
                        try:
                            snapshot = await self._snapshot(row)
                        except KeyProviderUnavailableError as exc:
                            deferred_target = (
                                row["tenant_id"],
                                row["job_id"],
                                row["attempts"],
                                row["available_at"],
                                35,
                            )
                            deferred_error = exc
                            break
                        except RecordIntegrityError:
                            # Preserve encrypted evidence, quarantine this job, and allow
                            # the next poll to progress instead of poisoning the FIFO head.
                            await cur.execute(
                                """UPDATE proof_jobs SET status='failed',last_error='stored_input_rejected',
                                lease_token=NULL,lease_expires_at=NULL WHERE tenant_id=%s AND job_id=%s""",
                                (row["tenant_id"], row["job_id"]),
                            )
                            return None
                        if can_claim is not None:
                            remaining = scan_deadline - time.monotonic()
                            if remaining <= 0 and evaluated_count > 1:
                                return None
                            check_timeout = remaining if remaining > 0 else 0.25
                            try:
                                eligible = can_claim(snapshot, cur.connection)
                                if inspect.isawaitable(eligible):
                                    async with asyncio.timeout(check_timeout):
                                        eligible = await eligible
                            except KeyProviderUnavailableError as exc:
                                deferred_target = (
                                    row["tenant_id"],
                                    row["job_id"],
                                    row["attempts"],
                                    row["available_at"],
                                    35,
                                )
                                deferred_error = exc
                                break
                            except asyncio.CancelledError:
                                if evaluated_count == 1 and time.monotonic() >= scan_deadline:
                                    deferred_target = (
                                        row["tenant_id"],
                                        row["job_id"],
                                        row["attempts"],
                                        row["available_at"],
                                        5,
                                    )
                                raise
                            except TimeoutError:
                                if evaluated_count == 1:
                                    # Candidate exhausted a full scan budget on its own: defer briefly
                                    # without charging an attempt so healthy jobs behind it can proceed.
                                    deferred_target = (
                                        row["tenant_id"],
                                        row["job_id"],
                                        row["attempts"],
                                        row["available_at"],
                                        5,
                                    )
                                    break
                                return None
                            if not eligible:
                                if cursor_out is not None:
                                    cursor_out[:] = [row_cursor]
                                continue
                        if cursor_out is not None:
                            cursor_out.clear()
                        token = secrets.token_hex(32)
                        await cur.execute(
                            """UPDATE proof_jobs SET status='proving', attempts=attempts+1,lease_token=%s,
                            lease_expires_at=%s WHERE tenant_id=%s AND job_id=%s RETURNING *""",
                            (token, now + LEASE_SECONDS, row["tenant_id"], row["job_id"]),
                        )
                        updated = await cur.fetchone()
                        return JobClaim(
                            replace(snapshot, status=updated["status"], attempts=updated["attempts"]), token
                        )
                    if deferred_target is not None:
                        break
                    if len(rows) < _CLAIM_SCAN_BATCH:
                        return None
                    last = rows[-1]
                    cursor_key = (last["available_at"], last["created_at"], last["job_id"])
        except asyncio.CancelledError:
            if deferred_target is None:
                raise
            cancelled = True
        tid, jid, exp_attempts, exp_available_at, defer_delay = deferred_target
        defer_task = asyncio.ensure_future(
            self._defer_kms_unavailable(
                tid,
                jid,
                expected_attempts=exp_attempts,
                expected_available_at=exp_available_at,
                delay_seconds=defer_delay,
            )
        )
        while not defer_task.done():
            try:
                await asyncio.shield(defer_task)
            except asyncio.CancelledError:
                cancelled = True
        if cancelled:
            raise asyncio.CancelledError
        if deferred_error is not None:
            raise deferred_error
        return None

    async def heartbeat(self, claim: JobClaim) -> str:
        async with self._transaction() as cur:
            # Acquire the row lock BEFORE evaluating the live DB clock so a competing
            # transaction's lock-wait duration cannot make the CTE clock stale.
            await cur.execute(
                """SELECT 1 FROM proof_jobs WHERE tenant_id=%s AND job_id=%s
                AND lease_token=%s AND status IN ('proving','cancelling') FOR UPDATE""",
                (claim.snapshot.principal.tenant_id, claim.snapshot.job_id, claim.token),
            )
            if await cur.fetchone() is None:
                raise LeaseLost("job_lease_lost")
            sampled = await self._clock(cur)
            await cur.execute(
                """WITH clk AS (
                    SELECT GREATEST(%s::bigint, floor(extract(epoch FROM clock_timestamp()))::bigint) AS now
                )
                UPDATE proof_jobs AS j
                SET lease_expires_at = CASE
                    WHEN j.expires_at > clk.now THEN clk.now + %s
                    ELSE j.lease_expires_at
                END
                FROM clk
                WHERE j.tenant_id = %s AND j.job_id = %s AND j.lease_token = %s
                  AND j.status IN ('proving', 'cancelling')
                  AND j.lease_expires_at > clk.now
                RETURNING j.status, (j.expires_at <= clk.now) AS expired""",
                (
                    sampled,
                    LEASE_SECONDS,
                    claim.snapshot.principal.tenant_id,
                    claim.snapshot.job_id,
                    claim.token,
                ),
            )
            row = await cur.fetchone()
            if row is None:
                raise LeaseLost("job_lease_lost")
            return "job_expired" if row["expired"] else row["status"]

    async def cancel(self, principal: Principal, job_id: str) -> str:
        authorize(principal)
        job_identifier(job_id)
        async with self._transaction() as cur:
            await cur.execute(
                """SELECT * FROM proof_jobs WHERE tenant_id=%s AND actor_id=%s AND job_id=%s FOR UPDATE""",
                (principal.tenant_id, principal.actor_id, job_id),
            )
            row = await cur.fetchone()
            if row is None:
                raise ProofJobError("job_not_found")
            if row["status"] == "completed":
                raise ProofJobError("job_already_completed")
            status = {"queued": "cancelled", "proving": "cancelling"}.get(row["status"], row["status"])
            await cur.execute(
                "UPDATE proof_jobs SET status=%s WHERE tenant_id=%s AND job_id=%s",
                (status, principal.tenant_id, job_id),
            )
            return status

    async def retry(self, principal: Principal, job_id: str) -> str:
        authorize(principal)
        job_identifier(job_id)
        async with self._transaction() as cur:
            control = await self._control(cur)
            now = await self._clock(cur)
            await self._recover(cur, now)
            await cur.execute(
                """SELECT * FROM proof_jobs WHERE tenant_id=%s AND actor_id=%s AND job_id=%s FOR UPDATE""",
                (principal.tenant_id, principal.actor_id, job_id),
            )
            row = await cur.fetchone()
            if row is None:
                raise ProofJobError("job_not_found")
            if row["status"] in ("queued", "proving"):
                return row["status"]
            if row["status"] != "failed" or row["attempts"] >= 3 or row["expires_at"] <= now:
                raise ProofJobError("job_retry_unavailable")
            await self._admit(cur, control, principal.tenant_id)
            await cur.execute(
                "UPDATE proof_jobs SET status='queued',available_at=%s WHERE tenant_id=%s AND job_id=%s",
                (now, principal.tenant_id, job_id),
            )
            return "queued"

    async def finish(
        self,
        claim: JobClaim,
        *,
        result: dict | None = None,
        error: str | None = None,
        retryable=False,
        conn=None,
    ):
        """Call only after owned subprocesses are reaped. A stale lease never writes."""
        if (result is None) == (error is None) or (
            error is not None and (type(error) is not str or error not in ERRORS)
        ):
            raise ProofJobError("invalid_job_completion")
        if type(retryable) is not bool:
            raise ProofJobError("invalid_job_completion")
        if result is not None:
            try:
                if type(result) is not dict or len(canonical_bytes(result)) > 16384:
                    raise ValueError("shape")
            except (ValueError, TypeError, RecursionError):
                raise ProofJobError("invalid_job_result") from None
        async with self._transaction(conn=conn) as cur:
            await cur.execute(
                """SELECT * FROM proof_jobs WHERE tenant_id=%s AND job_id=%s AND lease_token=%s
                AND status IN ('proving','cancelling') FOR UPDATE""",
                (claim.snapshot.principal.tenant_id, claim.snapshot.job_id, claim.token),
            )
            row = await cur.fetchone()
            # Sample DB clock AFTER acquiring FOR UPDATE so lock-wait latency never
            # bypasses lease expiry or job expiry checks.
            now = await self._clock(cur)
            if row is None or row["lease_expires_at"] <= now:
                raise LeaseLost("job_lease_lost")
            empty_seal = {"key_id": None, "content_tag": None, "nonce": None, "ciphertext": None}
            seal = empty_seal
            if row["status"] == "cancelling":
                status, error = "cancelled", None
            elif row["expires_at"] <= now:
                status, error = "failed", "job_expired"
            elif result is not None:
                status = "completed"
                seal = await self._cipher.aseal(row["tenant_id"], "proof-job-result", row["job_id"], 1, result)
                # Re-sample clock after potentially slow KMS wrap_dek; final lease and job
                # expiry are enforced atomically inside the UPDATE below via clock_timestamp().
                now = await self._clock(cur)
            elif retryable and row["attempts"] < 3:
                status = "queued"
            else:
                status = "failed"
            await cur.execute(
                """WITH clk AS (
                    SELECT GREATEST(%s::bigint, floor(extract(epoch FROM clock_timestamp()))::bigint) AS now
                )
                UPDATE proof_jobs AS j
                SET status = CASE
                        WHEN j.status = 'cancelling' THEN 'cancelled'
                        WHEN j.expires_at <= clk.now THEN 'failed'
                        ELSE %s::text
                    END,
                    last_error = CASE
                        WHEN j.status = 'cancelling' THEN NULL
                        WHEN j.expires_at <= clk.now THEN 'job_expired'
                        ELSE %s::text
                    END,
                    available_at = clk.now + %s,
                    lease_token = NULL,
                    lease_expires_at = NULL,
                    result_key_id = CASE
                        WHEN j.status = 'cancelling' OR j.expires_at <= clk.now THEN NULL
                        ELSE %s::text
                    END,
                    result_content_tag = CASE
                        WHEN j.status = 'cancelling' OR j.expires_at <= clk.now THEN NULL
                        ELSE %s::text
                    END,
                    result_nonce = CASE
                        WHEN j.status = 'cancelling' OR j.expires_at <= clk.now THEN NULL
                        ELSE %s::bytea
                    END,
                    result_ciphertext = CASE
                        WHEN j.status = 'cancelling' OR j.expires_at <= clk.now THEN NULL
                        ELSE %s::bytea
                    END
                FROM clk
                WHERE j.tenant_id = %s AND j.job_id = %s AND j.lease_token = %s
                  AND j.status IN ('proving', 'cancelling')
                  AND j.lease_expires_at > clk.now
                RETURNING j.status""",
                (
                    now,
                    status,
                    error,
                    2 ** row["attempts"],
                    seal["key_id"],
                    seal["content_tag"],
                    seal["nonce"],
                    seal["ciphertext"],
                    row["tenant_id"],
                    row["job_id"],
                    claim.token,
                ),
            )
            updated = await cur.fetchone()
            if updated is None:
                raise LeaseLost("job_lease_lost")
            return updated["status"]

    async def configure(self, *, max_concurrent: int, max_pending: int, max_tenant_pending: int):
        """Operator-only configuration; never exposed as a tenant API operation."""
        for value, high in ((max_concurrent, 4), (max_pending, 1024), (max_tenant_pending, 64)):
            if type(value) is not int or not 1 <= value <= high:
                raise ProofJobError("invalid_queue_limit")
        async with self._transaction() as cur:
            await self._control(cur)
            await cur.execute("SELECT count(*) AS count FROM proof_jobs WHERE status IN ('proving','cancelling')")
            if (await cur.fetchone())["count"]:
                raise ProofJobError("queue_has_active_workers")
            await cur.execute(
                """UPDATE proof_job_control SET max_concurrent=%s,max_pending=%s,max_tenant_pending=%s
                WHERE singleton""",
                (max_concurrent, max_pending, max_tenant_pending),
            )

    async def list_jobs(self, principal: Principal, *, limit: int = 50) -> list[dict]:
        """List recent job metadata for the authenticated tenant without decrypting private inputs."""
        authorize(principal)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ProofJobError("invalid_limit")
        async with self._transaction() as cur:
            await cur.execute(
                """SELECT job_id, status, attempts, created_at, expires_at, last_error
                FROM proof_jobs
                WHERE tenant_id = %s
                ORDER BY created_at DESC, job_id DESC
                LIMIT %s""",
                (principal.tenant_id, limit),
            )
            rows = await cur.fetchall()
            return [
                {
                    "job_id": row["job_id"],
                    "status": row["status"],
                    "attempts": row["attempts"],
                    "created_at": row["created_at"],
                    "expires_at": row["expires_at"],
                    "last_error": row["last_error"],
                }
                for row in rows
            ]
