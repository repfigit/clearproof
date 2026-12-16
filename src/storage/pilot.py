"""Tenant-bound encrypted records and atomic operations for the pilot service.

This is a storage boundary, not a proof verifier. Application services must
validate credential/proof authenticity and current policy before consuming.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import math
import re
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Awaitable, Callable

from psycopg.errors import ForeignKeyViolation, UniqueViolation
from psycopg.rows import dict_row

from src.auth.principal import Principal
from src.protocol.canonical import canonical_bytes, record_digest
from src.protocol.root_quorum import QuorumAttestedRoot
from src.protocol.root_snapshot import root_scope_id
from src.storage.database import Database
from src.storage.pilot_cipher import RecordCipher
from src.storage.pilot_kinds import MUTABLE_PILOT_RECORD_KINDS, WRITE_ROLES
from src.storage.worm_audit import WormAuditAppendRequest, append_worm_entry_on_conn

_WRITE_ROLES = WRITE_ROLES
_OPERATIONS = {
    "issue-credential": "credential:issue",
    "revoke-credential": "credential:revoke",
    "record-proof": "proof:generate",
    "consume-proof": "proof:consume",
    "ingest-event": "events:ingest",
    "observe-proof": "observations:write",
    "approve-policy": "policy:approve",
    "activate-policy": "policy:activate",
    "sanctions-rescreen-page": "tenant:admin",
    "update-root": "tenant:admin",
    "upsert-trust-profile": "tenant:admin",
    "create-transfer-session": "proof:generate",
}


class RecordConflict(Exception):
    """Existing immutable record, changed request or stale expected revision."""


class ReplayConflict(Exception):
    """Authorization nullifier is already consumed in this tenant."""


class TransferConsumptionIndexIncomplete(ValueError):
    """Pre-upgrade consumptions lack transfer-digest backfill; new authorizations fail closed."""


@dataclass(frozen=True)
class RecordSnapshot:
    revision: int
    value: dict = field(repr=False)


def _check_transfer_digest(transfer_digest: str) -> None:
    if type(transfer_digest) is not str or not re.fullmatch(r"[0-9a-f]{64}", transfer_digest):
        raise ValueError("Expected canonical 32-byte transfer digest")


def _identifier(value: str) -> str:
    if type(value) is not str or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", value):
        raise ValueError("Expected opaque record identifier")
    return value


def _kind(value: str) -> str:
    if value not in _WRITE_ROLES:
        raise ValueError("Unsupported pilot record kind")
    return value


class PilotStore:
    def __init__(self, db: Database, cipher: RecordCipher, principal: Principal):
        self._db, self._cipher = db, cipher
        self._principal = Principal.model_validate(principal)

    @property
    def tenant_id(self) -> str:
        return self._principal.tenant_id

    @asynccontextmanager
    async def transaction(self):
        # Serialize mutations within a tenant, not across the deployment. A hash
        # collision can only add contention; every query still uses full tenant ID.
        lock = int.from_bytes(
            hashlib.sha256(("clearproof/pilot/" + self.tenant_id).encode()).digest()[:8], "big", signed=True
        )
        async with asyncio.timeout(30):
            async with self._db.connection() as conn:
                await conn.execute("SELECT pg_advisory_xact_lock(%s)", (lock,))
                tx = PilotTransaction(conn, self._cipher, self._principal)
                try:
                    yield tx
                finally:
                    tx._closed = True

    async def read(self, kind: str, record_id: str, *, revision: int | None = None) -> RecordSnapshot | None:
        self._principal.require("evidence:decrypt")
        _kind(kind)
        _identifier(record_id)
        async with self._db.connection() as conn:
            tx = PilotTransaction(conn, self._cipher, self._principal)
            try:
                return await tx.read(kind, record_id, revision=revision)
            finally:
                tx._closed = True

    async def get(self, kind: str, record_id: str) -> dict | None:
        snapshot = await self.read(kind, record_id)
        return snapshot.value if snapshot else None

    def _idempotency_binding(self, operation: str, key: str, request: dict) -> tuple[str, str]:
        if operation not in _OPERATIONS:
            raise ValueError("Unsupported pilot operation")
        self._principal.require(_OPERATIONS[operation])
        _identifier(key)
        request_digest = record_digest(
            "clearproof/idempotent-request/v1",
            {
                "actor_id": self._principal.actor_id,
                "operation": operation,
                "request": request,
            },
        )
        record_id = hashlib.sha256((operation + "\0" + key).encode()).hexdigest()
        return record_id, request_digest

    async def lookup_idempotent_on_tx(
        self, tx: "PilotTransaction", operation: str, key: str, request: dict
    ) -> dict | None:
        """Check an idempotency record inside an already-open tenant transaction."""
        record_id, request_digest = self._idempotency_binding(operation, key, request)
        row = await tx._row("idempotency", record_id)
        if not row:
            return None
        cached = await self._cipher.aopen(self.tenant_id, "idempotency", record_id, row)
        if not hmac.compare_digest(cached["request_digest"], request_digest):
            raise RecordConflict("Idempotency key belongs to a different request or actor")
        return cached["result"]

    async def lookup_idempotent(self, operation: str, key: str, request: dict) -> dict | None:
        """Check an idempotency record in a short transaction without running slow work."""
        async with self.transaction() as tx:
            return await self.lookup_idempotent_on_tx(tx, operation, key, request)

    async def run_idempotent(
        self,
        operation: str,
        key: str,
        request: dict,
        callback: Callable[["PilotTransaction"], Awaitable[dict]],
        *,
        after_idempotency: Callable[["PilotTransaction"], Awaitable[None]] | None = None,
    ) -> dict:
        record_id, request_digest = self._idempotency_binding(operation, key, request)
        async with self.transaction() as tx:
            row = await tx._row("idempotency", record_id)
            if row:
                cached = await self._cipher.aopen(self.tenant_id, "idempotency", record_id, row)
                if not hmac.compare_digest(cached["request_digest"], request_digest):
                    raise RecordConflict("Idempotency key belongs to a different request or actor")
                return cached["result"]
            result = await callback(tx)
            if type(result) is not dict:
                raise ValueError("Idempotent operation result must be an object")
            await tx._put("idempotency", record_id, {"request_digest": request_digest, "result": result}, None)
            if after_idempotency is not None:
                await after_idempotency(tx)
            return result


class PilotTransaction:
    def __init__(self, conn, cipher: RecordCipher, principal: Principal):
        self._conn, self._cipher, self._principal = conn, cipher, principal
        self._closed = False

    @property
    def tenant_id(self) -> str:
        return self._principal.tenant_id

    def _check_open(self):
        if self._closed:
            raise RuntimeError("Pilot transaction is closed")

    async def db_clock_seconds(self) -> float:
        """Read PostgreSQL's own ``clock_timestamp()`` in epoch seconds inside this transaction."""
        self._check_open()
        async with self._conn.cursor() as cur:
            await cur.execute("SELECT EXTRACT(EPOCH FROM clock_timestamp())::double precision")
            row = await cur.fetchone()
        return float(row[0])

    async def enforce_commit_deadline(self, *, deadline_db: float) -> None:
        """Atomically assert remaining budget on PG ``clock_timestamp()`` and arm ``transaction_timeout``."""
        self._check_open()
        if not isinstance(deadline_db, (int, float)) or isinstance(deadline_db, bool) or not math.isfinite(deadline_db):
            raise ValueError("Commit deadline must be a finite epoch timestamp")
        async with self._conn.cursor() as cur:
            await cur.execute(
                """WITH budget AS (
                    SELECT FLOOR(
                        (%s::double precision - EXTRACT(EPOCH FROM clock_timestamp())::double precision) * 1000.0
                    )::bigint AS rem_ms
                )
                SELECT
                    rem_ms,
                    CASE WHEN rem_ms > 0 THEN
                        set_config('transaction_timeout', LEAST(rem_ms, 30000)::text || 'ms', true)
                    END,
                    CASE WHEN rem_ms > 0 THEN
                        set_config('statement_timeout', LEAST(rem_ms, 30000)::text || 'ms', true)
                    END
                FROM budget""",
                (float(deadline_db),),
            )
            row = await cur.fetchone()
        remaining_ms = int(row[0])
        if remaining_ms <= 0:
            raise TimeoutError("Authorization validity deadline expired at database commit boundary")

    def require_issuer(self, issuer_did: str) -> None:
        self._check_open()
        self._principal.require_issuer(issuer_did)

    def require_admin(self) -> None:
        self._check_open()
        self._principal.require("tenant:admin")

    async def _row(self, kind: str, record_id: str, revision: int | None = None) -> dict | None:
        self._check_open()
        if revision is not None and (type(revision) is not int or not 1 <= revision <= 2**53 - 1):
            raise ValueError("Revision must be a positive safe integer")
        query = "SELECT * FROM pilot_records WHERE tenant_id=%s AND kind=%s AND record_id=%s"
        params = [self._principal.tenant_id, kind, record_id]
        if revision is not None:
            query += " AND revision=%s"
            params.append(revision)
        async with self._conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(query + " ORDER BY revision DESC LIMIT 1", params)
            return await cur.fetchone()

    async def read(self, kind: str, record_id: str, *, revision: int | None = None) -> RecordSnapshot | None:
        self._principal.require("evidence:decrypt")
        row = await self._row(_kind(kind), _identifier(record_id), revision)
        if row is None:
            return None
        value = await self._cipher.aopen(self.tenant_id, kind, record_id, row)
        return RecordSnapshot(row["revision"], value)

    async def get(self, kind: str, record_id: str) -> dict | None:
        snapshot = await self.read(kind, record_id)
        return snapshot.value if snapshot else None

    async def put(self, kind: str, record_id: str, value: dict, *, expected_revision: int | None = None) -> int:
        self._principal.require(_WRITE_ROLES[_kind(kind)])
        return await self._put(kind, _identifier(record_id), value, expected_revision)

    async def append_worm_audit(
        self,
        *,
        event_type: str,
        transfer_ref: str,
        occurred_at: int,
        metadata: dict | None = None,
    ) -> dict:
        """Atomically append a hash-chained WORM audit entry inside this tenant transaction."""
        self._check_open()
        request = WormAuditAppendRequest(
            event_type=event_type,
            transfer_ref=transfer_ref,
            occurred_at=occurred_at,
            metadata=metadata or {},
        )
        return await append_worm_entry_on_conn(self._conn, self._cipher, self._principal, request)

    async def record_ids(self, kind: str, *, after: str | None = None, limit: int = 256) -> list[str]:
        """Bounded, tenant-filtered keyset scan within the held transaction."""
        self._check_open()
        self._principal.require("evidence:decrypt")
        _kind(kind)
        if type(limit) is not int or not 1 <= limit <= 256:
            raise ValueError("Scan limit must be 1–256")
        if after is not None:
            _identifier(after)
        rows = await (
            await self._conn.execute(
                'SELECT DISTINCT record_id COLLATE "C" FROM pilot_records WHERE tenant_id=%s AND kind=%s '
                'AND record_id COLLATE "C" > %s COLLATE "C" ORDER BY record_id COLLATE "C" LIMIT %s',
                (self.tenant_id, kind, after or "", limit),
            )
        ).fetchall()
        return [row[0] for row in rows]

    async def rescreen_records(self, credentials: list[str], sessions: list[str]) -> dict[tuple[str, str], dict]:
        """Fetch both immutable inventories and revocations in one tenant-scoped query."""
        self._check_open()
        self.require_admin()
        self._principal.require("evidence:decrypt")
        async with self._conn.cursor(row_factory=dict_row) as cur:
            await cur.execute(
                """SELECT * FROM pilot_records WHERE tenant_id=%s AND
                ((kind IN ('credential','revocation') AND record_id = ANY(%s))
                 OR (kind='transfer-session' AND record_id = ANY(%s)))""",
                (self.tenant_id, credentials, sessions),
            )
            rows = await cur.fetchall()
        records = {}
        for row in rows:
            kind, key = row["kind"], row["record_id"]
            records[kind, key] = await self._cipher.aopen(self.tenant_id, kind, key, row)
        return records

    async def rescreen_inventory_count(self) -> int:
        """Both inventories are append-only, with one row per ID."""
        self._check_open()
        self.require_admin()
        self._principal.require("evidence:decrypt")
        row = await (
            await self._conn.execute(
                "SELECT count(*) FROM pilot_records WHERE tenant_id=%s AND kind IN ('credential','transfer-session')",
                (self.tenant_id,),
            )
        ).fetchone()
        return row[0]

    async def _put(self, kind: str, record_id: str, value: dict, expected_revision: int | None) -> int:
        self._check_open()
        if expected_revision is not None and (
            type(expected_revision) is not int or not 1 <= expected_revision < 2**53 - 1
        ):
            raise ValueError("Expected revision must allow a positive safe-integer successor")
        row = await self._row(kind, record_id)
        if (row is None and expected_revision is not None) or (row and row["revision"] != expected_revision):
            raise RecordConflict("Record already exists or expected revision differs")
        # Proofs/events/receipts/revocations/idempotency results are append-only.
        if row and kind not in MUTABLE_PILOT_RECORD_KINDS:
            raise RecordConflict("Pilot record is immutable")
        revision = (row["revision"] if row else 0) + 1
        sealed = await self._cipher.aseal(self._principal.tenant_id, kind, record_id, revision, value)
        await self._conn.execute(
            """INSERT INTO pilot_records
            (tenant_id,kind,record_id,revision,key_id,content_tag,nonce,ciphertext)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
            (
                self._principal.tenant_id,
                kind,
                record_id,
                revision,
                sealed["key_id"],
                sealed["content_tag"],
                sealed["nonce"],
                sealed["ciphertext"],
            ),
        )
        return revision

    async def adopt_quorum_head(
        self,
        record_id: str,
        value: dict,
        *,
        legacy_kind: str,
        legacy_record_id: str,
        revision: int,
    ) -> int:
        """Create the first canonical ``root-quorum`` head as the direct successor of a legacy quorum head."""
        self._check_open()
        self._principal.require(_WRITE_ROLES["root-quorum"])
        _identifier(record_id)
        if legacy_kind not in ("sanctions-root", "issuer-root", "issuance-root"):
            raise ValueError("Invalid legacy quorum root kind")
        _identifier(legacy_record_id)
        expected_id = record_digest("clearproof/root-quorum-head/v1", {"kind": legacy_kind, "scope": legacy_record_id})
        if record_id != expected_id:
            raise ValueError("Canonical quorum head ID does not match legacy scope")
        if type(revision) is not int or not 2 <= revision <= 2**53 - 1:
            raise ValueError("Adopted quorum head revision must be at least two")
        if await self._row("root-quorum", record_id) is not None:
            raise RecordConflict("Canonical quorum head already exists")
        legacy = await self._row(legacy_kind, legacy_record_id)
        if legacy is None or revision != legacy["revision"] + 1:
            raise RecordConflict("Adopted quorum head must extend the retained legacy revision")
        legacy_value = await self._cipher.aopen(self._principal.tenant_id, legacy_kind, legacy_record_id, legacy)
        if not isinstance(legacy_value, dict) or legacy_value.get("schema_version") != "clearproof-root-quorum-v1":
            raise RecordConflict("Legacy record is not a quorum-attested root")
        try:
            legacy_bundle = QuorumAttestedRoot.model_validate_json(canonical_bytes(legacy_value))
            new_bundle = QuorumAttestedRoot.model_validate_json(canonical_bytes(value))
        except (ValueError, TypeError):
            raise RecordConflict("Adopted or legacy quorum root payload is invalid") from None
        legacy_snap = legacy_bundle.snapshot
        new_snap = new_bundle.snapshot
        if (
            legacy_snap.tenant_id != self._principal.tenant_id
            or legacy_snap.kind != legacy_kind
            or legacy_snap.revision != legacy["revision"]
            or root_scope_id(legacy_snap) != legacy_record_id
            or new_snap.tenant_id != self._principal.tenant_id
            or new_snap.kind != legacy_kind
            or root_scope_id(new_snap) != legacy_record_id
            or new_snap.revision != revision
            or new_snap.previous_digest != legacy_snap.digest
            or new_snap.issued_at < legacy_snap.issued_at
            or new_snap.chain_id != legacy_snap.chain_id
            or new_snap.registry_address != legacy_snap.registry_address
            or new_snap.tree_depth != legacy_snap.tree_depth
            or new_snap.issuer_did != legacy_snap.issuer_did
        ):
            raise RecordConflict("Adopted quorum head payload does not extend legacy root")
        sealed = await self._cipher.aseal(self._principal.tenant_id, "root-quorum", record_id, revision, value)
        await self._conn.execute(
            """INSERT INTO pilot_records
            (tenant_id,kind,record_id,revision,key_id,content_tag,nonce,ciphertext)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s)""",
            (
                self._principal.tenant_id,
                "root-quorum",
                record_id,
                revision,
                sealed["key_id"],
                sealed["content_tag"],
                sealed["nonce"],
                sealed["ciphertext"],
            ),
        )
        return revision

    async def index_enrollment(self, record_id: str, scope_digest: str) -> None:
        self._check_open()
        self._principal.require("credential:issue")
        if not all(type(v) is str and re.fullmatch(r"[0-9a-f]{64}", v) for v in (record_id, scope_digest)):
            raise ValueError("Invalid enrollment index binding")
        inserted = await (
            await self._conn.execute(
                "INSERT INTO pilot_enrollment_index (tenant_id,record_id,scope_digest) VALUES (%s,%s,%s) "
                "ON CONFLICT (tenant_id,record_id) DO NOTHING RETURNING record_id",
                (self.tenant_id, record_id, scope_digest),
            )
        ).fetchone()
        row = await (
            await self._conn.execute(
                "SELECT scope_digest FROM pilot_enrollment_index WHERE tenant_id=%s AND record_id=%s",
                (self.tenant_id, record_id),
            )
        ).fetchone()
        if row != (scope_digest,):
            raise RecordConflict("Enrollment index scope differs")
        # Encrypted per-audience counts authenticate index completeness. This
        # internal write path does not expose private records to an issue-only
        # caller; service enrollment verification still establishes issuer scope.
        head = await self._row("enrollment-inventory", scope_digest)
        if head is None:
            scopes = await (
                await self._conn.execute(
                    "SELECT count(DISTINCT scope_digest) FROM pilot_enrollment_index WHERE tenant_id=%s",
                    (self.tenant_id,),
                )
            ).fetchone()
            if scopes[0] > 256:
                raise RecordConflict("Enrollment inventory audience capacity exceeded")
        count = 0
        if head:
            value = await self._cipher.aopen(self.tenant_id, "enrollment-inventory", scope_digest, head)
            if (
                type(value.get("count")) is not int
                or not 1 <= value["count"] < 2**53 - 1
                or value.get("scope_digest") != scope_digest
            ):
                raise RecordConflict("Enrollment inventory head is inconsistent")
            count = value["count"]
        expected = count + (1 if inserted else 0)
        actual = await (
            await self._conn.execute(
                "SELECT count(*) FROM pilot_enrollment_index WHERE tenant_id=%s AND scope_digest=%s",
                (self.tenant_id, scope_digest),
            )
        ).fetchone()
        if actual != (expected,):
            raise RecordConflict("Enrollment inventory count differs")
        if inserted:
            await self._put(
                "enrollment-inventory",
                scope_digest,
                dict(scope_digest=scope_digest, count=expected),
                head["revision"] if head else None,
            )

    async def check_enrollment_inventory(self) -> None:
        self._check_open()
        self._principal.require("evidence:decrypt")
        row = await (
            await self._conn.execute(
                "SELECT EXISTS (SELECT 1 FROM pilot_records r WHERE r.tenant_id=%s AND r.kind='credential' "
                "AND NOT EXISTS (SELECT 1 FROM pilot_enrollment_index i "
                "WHERE i.tenant_id=r.tenant_id AND i.record_id=r.record_id))",
                (self.tenant_id,),
            )
        ).fetchone()
        if row != (False,):
            raise ValueError("Enrollment inventory is incomplete; validated backfill is required")
        scopes = await (
            await self._conn.execute(
                'SELECT scope_digest COLLATE "C", count(*) FROM pilot_enrollment_index WHERE tenant_id=%s '
                'GROUP BY scope_digest COLLATE "C" ORDER BY scope_digest COLLATE "C" LIMIT 257',
                (self.tenant_id,),
            )
        ).fetchall()
        ids = await self.record_ids("enrollment-inventory")
        if (
            len(scopes) > 256
            or [scope for scope, _ in scopes] != ids
            or (len(ids) == 256 and await self.record_ids("enrollment-inventory", after=ids[-1], limit=1))
        ):
            raise ValueError("Enrollment inventory scope set differs or exceeds capacity")
        for scope, count in scopes:
            head = await self.get("enrollment-inventory", scope)
            if head is None or type(head.get("count")) is not int or head != dict(scope_digest=scope, count=count):
                raise ValueError("Enrollment inventory count differs")

    async def enrollment_ids(self, scope_digest: str, *, after: str | None = None, limit: int = 64) -> list[str]:
        self._check_open()
        self._principal.require("evidence:decrypt")
        if (
            type(limit) is not int
            or not 1 <= limit <= 65
            or type(scope_digest) is not str
            or not re.fullmatch(r"[0-9a-f]{64}", scope_digest)
            or (after is not None and (type(after) is not str or not re.fullmatch(r"[0-9a-f]{64}", after)))
        ):
            raise ValueError("Invalid enrollment inventory page")
        rows = await (
            await self._conn.execute(
                'SELECT record_id COLLATE "C" FROM pilot_enrollment_index '
                'WHERE tenant_id=%s AND scope_digest COLLATE "C" = %s COLLATE "C" '
                'AND record_id COLLATE "C" > %s COLLATE "C" ORDER BY record_id COLLATE "C" LIMIT %s',
                (self.tenant_id, scope_digest, after or "", limit),
            )
        ).fetchall()
        return [row[0] for row in rows]

    async def event_scopes(self, *, after: str | None, limit: int) -> list[str]:
        self._check_open()
        self._principal.require("evidence:decrypt")
        if type(limit) is not int or not 1 <= limit <= 16:
            raise ValueError("Invalid scope page limit")
        rows = await (
            await self._conn.execute(
                'SELECT DISTINCT scope_digest COLLATE "C" FROM pilot_event_index WHERE tenant_id=%s '
                'AND scope_digest COLLATE "C" > %s COLLATE "C" '
                'ORDER BY scope_digest COLLATE "C" LIMIT %s',
                (self.tenant_id, _identifier(after) if after else "", limit + 1),
            )
        ).fetchall()
        return [row[0] for row in rows]

    async def event_ids(self, scope_digest: str) -> list[str]:
        self._check_open()
        self._principal.require("evidence:decrypt")
        rows = await (
            await self._conn.execute(
                'SELECT record_id COLLATE "C" FROM pilot_event_index '
                'WHERE tenant_id=%s AND scope_digest COLLATE "C" = %s COLLATE "C" '
                'ORDER BY record_id COLLATE "C" LIMIT 257',
                (self.tenant_id, _identifier(scope_digest)),
            )
        ).fetchall()
        if len(rows) > 256:
            raise ValueError("Transfer event capacity exceeded")
        return [row[0] for row in rows]

    async def index_event(
        self,
        record_id: str,
        scope_digest: str,
        stream_digest: str,
        sequence: int,
        *,
        allow_equal_sequence: bool = False,
    ) -> None:
        self._check_open()
        self._principal.require("events:ingest")
        if type(sequence) is not int or not 1 <= sequence <= 2**53 - 1:
            raise ValueError("Invalid source sequence")
        try:
            await self._conn.execute(
                "INSERT INTO pilot_event_index "
                "(tenant_id, record_id, scope_digest, stream_digest, source_sequence, allow_equal_sequence) "
                "VALUES (%s,%s,%s,%s,%s,%s)",
                (
                    self.tenant_id,
                    _identifier(record_id),
                    _identifier(scope_digest),
                    _identifier(stream_digest),
                    sequence,
                    bool(allow_equal_sequence),
                ),
            )
        except UniqueViolation:
            raise RecordConflict("Event identity or source sequence already exists") from None

    async def _has_unindexed_consumptions(self) -> bool:
        row = await (
            await self._conn.execute(
                "SELECT EXISTS (SELECT 1 FROM pilot_consumptions c WHERE c.tenant_id=%s "
                "AND NOT EXISTS (SELECT 1 FROM pilot_transfer_consumptions t "
                "WHERE t.tenant_id=c.tenant_id AND t.nullifier=c.nullifier))",
                (self._principal.tenant_id,),
            )
        ).fetchone()
        return row != (False,)

    async def check_transfer_consumption_index(self) -> None:
        self._check_open()
        self._principal.require("proof:inspect")
        if await self._has_unindexed_consumptions():
            raise TransferConsumptionIndexIncomplete(
                "Transfer consumption replay index is incomplete; validated backfill is required"
            )

    async def unindexed_consumptions(self, *, after: str | None = None, limit: int = 64) -> list[tuple[str, str]]:
        self._check_open()
        self._principal.require("tenant:admin")
        self._principal.require("evidence:decrypt")
        if (
            type(limit) is not int
            or not 1 <= limit <= 65
            or (after is not None and (type(after) is not str or not re.fullmatch(r"[0-9a-f]{64}", after)))
        ):
            raise ValueError("Invalid transfer consumption backfill page")
        rows = await (
            await self._conn.execute(
                "SELECT c.nullifier, c.proof_id FROM pilot_consumptions c "
                'WHERE c.tenant_id=%s AND c.nullifier COLLATE "C" > %s COLLATE "C" '
                "AND NOT EXISTS (SELECT 1 FROM pilot_transfer_consumptions t "
                "WHERE t.tenant_id=c.tenant_id AND t.nullifier=c.nullifier) "
                'ORDER BY c.nullifier COLLATE "C" LIMIT %s',
                (self._principal.tenant_id, after or "", limit),
            )
        ).fetchall()
        return [(row[0], row[1]) for row in rows]

    async def index_transfer_consumption(self, nullifier: str, transfer_digest: str) -> bool:
        self._check_open()
        self._principal.require("tenant:admin")
        self._principal.require("evidence:decrypt")
        if type(nullifier) is not str or not re.fullmatch(r"[0-9a-f]{64}", nullifier):
            raise ValueError("Expected canonical 32-byte nullifier")
        _check_transfer_digest(transfer_digest)
        existing = await (
            await self._conn.execute(
                "SELECT transfer_digest FROM pilot_transfer_consumptions WHERE tenant_id=%s AND nullifier=%s",
                (self._principal.tenant_id, nullifier),
            )
        ).fetchone()
        if existing is not None:
            if existing[0] != transfer_digest:
                raise RecordConflict("Transfer consumption index mismatch for nullifier")
            return False
        try:
            result = await self._conn.execute(
                """INSERT INTO pilot_transfer_consumptions (tenant_id,transfer_digest,nullifier)
                VALUES (%s,%s,%s) ON CONFLICT (tenant_id,transfer_digest) DO NOTHING RETURNING transfer_digest""",
                (self._principal.tenant_id, transfer_digest, nullifier),
            )
        except ForeignKeyViolation:
            raise RecordConflict("Consumption record does not exist for nullifier") from None
        if await result.fetchone() is None:
            raise ReplayConflict("Pre-upgrade duplicate transfer authorization detected during backfill")
        return True

    async def consume(self, nullifier: str, proof_id: str, *, transfer_digest: str) -> None:
        """Spend ``nullifier`` and claim ``transfer_digest``; each may be used once per tenant."""
        self._check_open()
        self._principal.require("proof:consume")
        _identifier(proof_id)
        if type(nullifier) is not str or not re.fullmatch(r"[0-9a-f]{64}", nullifier):
            raise ValueError("Expected canonical 32-byte nullifier")
        _check_transfer_digest(transfer_digest)
        if await self._has_unindexed_consumptions():
            raise TransferConsumptionIndexIncomplete(
                "Transfer consumption replay index is incomplete; validated backfill is required"
            )
        async with self._conn.transaction():
            result = await self._conn.execute(
                """INSERT INTO pilot_consumptions (tenant_id,nullifier,proof_id)
                VALUES (%s,%s,%s) ON CONFLICT (tenant_id,nullifier) DO NOTHING RETURNING nullifier""",
                (self._principal.tenant_id, nullifier, proof_id),
            )
            if await result.fetchone() is None:
                raise ReplayConflict("Authorization is already consumed")
            result = await self._conn.execute(
                """INSERT INTO pilot_transfer_consumptions (tenant_id,transfer_digest,nullifier)
                VALUES (%s,%s,%s) ON CONFLICT (tenant_id,transfer_digest) DO NOTHING RETURNING transfer_digest""",
                (self._principal.tenant_id, transfer_digest, nullifier),
            )
            if await result.fetchone() is None:
                raise ReplayConflict("Transfer is already authorized")

    async def is_transfer_authorized(self, transfer_digest: str) -> bool:
        self._check_open()
        self._principal.require("proof:inspect")
        _check_transfer_digest(transfer_digest)
        await self.check_transfer_consumption_index()
        result = await self._conn.execute(
            "SELECT 1 FROM pilot_transfer_consumptions WHERE tenant_id=%s AND transfer_digest=%s",
            (self._principal.tenant_id, transfer_digest),
        )
        return await result.fetchone() is not None

    async def is_consumed(self, nullifier: str) -> bool:
        return await self.consumed_proof_id(nullifier) is not None

    async def consumed_proof_id(self, nullifier: str) -> str | None:
        self._check_open()
        self._principal.require("proof:inspect")
        if type(nullifier) is not str or not re.fullmatch(r"[0-9a-f]{64}", nullifier):
            raise ValueError("Expected canonical 32-byte nullifier")
        result = await self._conn.execute(
            "SELECT proof_id FROM pilot_consumptions WHERE tenant_id=%s AND nullifier=%s",
            (self._principal.tenant_id, nullifier),
        )
        row = await result.fetchone()
        return row[0] if row is not None else None
