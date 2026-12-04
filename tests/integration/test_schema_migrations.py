"""Database lifecycle and the retained migration history against an isolated PostgreSQL schema.

The legacy 16-signal profile and its ``ProofStore`` were removed, but every entry in
``_SCHEMA_MIGRATIONS`` stays, in order: migration history is checked by position on
existing databases. Migration 7 (``migrate_public_signals``) still has to upgrade any
retained ``proofs`` rows, so these tests seed that table with raw SQL.
"""

from __future__ import annotations

import asyncio
import json
import os
import uuid

import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo
from psycopg.types.json import Jsonb

from src.storage import database as database_module
from src.storage.database import Database
from src.storage.signals import SCALAR_FIELD

pg = pytest.mark.skipif(not os.getenv("DATABASE_URL"), reason="requires isolated PostgreSQL via DATABASE_URL")
SIGNALS = ["1", "2", str(SCALAR_FIELD - 1)]


async def test_connect_requires_database_url(monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    db = Database()
    with pytest.raises(RuntimeError, match="DATABASE_URL"):
        await db.connect()
    assert not db.is_ready


@pytest.fixture
async def storage_db(monkeypatch):
    admin_url = os.environ["DATABASE_URL"]
    schema = "migration_test_" + uuid.uuid4().hex
    async with await psycopg.AsyncConnection.connect(admin_url) as conn:
        await conn.execute(sql.SQL("CREATE SCHEMA {}").format(sql.Identifier(schema)))
    monkeypatch.setenv("DATABASE_URL", make_conninfo(admin_url, options=f"-c search_path={schema}"))
    db = Database(pool_min=1, pool_max=2)
    try:
        yield db
    finally:
        await db.close()
        async with await psycopg.AsyncConnection.connect(admin_url) as conn:
            await conn.execute(sql.SQL("DROP SCHEMA {} CASCADE").format(sql.Identifier(schema)))


async def _connect():
    return await psycopg.AsyncConnection.connect(os.environ["DATABASE_URL"])


async def _insert_proof(conn, proof_id: str, public_signals) -> None:
    await conn.execute(
        """INSERT INTO proofs
        (proof_id, transfer_id, groth16_proof, public_signals, verification_key,
         originator_vasp_did, jurisdiction, amount_tier, proof_generated_at, proof_expires_at)
        VALUES (%s, 'synthetic-transfer', '{}', %s, '{}', 'did:web:synthetic.example', 'US', 1, 1, 2)""",
        (proof_id, Jsonb(public_signals)),
    )


async def _seed_six_migrations(public_signals) -> None:
    """Apply the six original migrations directly, then insert one retained proof row."""
    async with await _connect() as conn:
        for migration in database_module._SCHEMA_MIGRATIONS[:6]:
            await conn.execute(migration)
        await conn.execute("CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY)")
        await conn.execute("INSERT INTO schema_migrations SELECT generate_series(1, 6)")
        await _insert_proof(conn, "retained-000", public_signals)


async def _stored_signals(proof_id: str = "retained-000"):
    async with await _connect() as conn:
        row = await (
            await conn.execute("SELECT public_signals FROM proofs WHERE proof_id = %s", (proof_id,))
        ).fetchone()
        return row[0]


@pg
async def test_full_migration_and_reconnect_records_every_version(storage_db):
    await storage_db.connect()
    await storage_db.connect()  # idempotent while connected
    await storage_db.close()
    await storage_db.connect()
    async with storage_db.transaction() as tx, tx.connection() as conn:
        versions = await (await conn.execute("SELECT version FROM schema_migrations ORDER BY version")).fetchall()
    assert [row[0] for row in versions] == list(range(1, len(database_module._SCHEMA_MIGRATIONS) + 1))


@pg
async def test_concurrent_startup_is_serialized(storage_db):
    other = Database(pool_min=1, pool_max=1)
    try:
        await asyncio.gather(storage_db.connect(), storage_db.connect(), other.connect())
        assert storage_db.is_ready and other.is_ready
    finally:
        await other.close()


@pg
async def test_cancelled_startup_rolls_back_and_closes_connections(storage_db, monkeypatch):
    entered = asyncio.Event()
    connections = []

    async def pause_migration(conn):
        connections.append(conn)
        entered.set()
        await asyncio.Event().wait()

    original = database_module._SCHEMA_MIGRATIONS
    monkeypatch.setattr(database_module, "_SCHEMA_MIGRATIONS", [*original, pause_migration])
    task = asyncio.create_task(storage_db.connect())
    await asyncio.wait_for(entered.wait(), timeout=5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert not storage_db.is_ready
    assert all(conn.closed for conn in connections)
    async with await _connect() as conn:
        assert (await (await conn.execute("SELECT to_regclass('schema_migrations')")).fetchone())[0] is None
    monkeypatch.setattr(database_module, "_SCHEMA_MIGRATIONS", original)
    await storage_db.connect()
    assert storage_db.is_ready


@pg
@pytest.mark.parametrize("encoding", ["python-list", "json-string", "json-array"])
async def test_retained_signals_are_upgraded_to_json_arrays(storage_db, encoding):
    encoded = {"python-list": str(SIGNALS), "json-string": json.dumps(SIGNALS), "json-array": SIGNALS}[encoding]
    await _seed_six_migrations(encoded)
    await storage_db.connect()
    assert await _stored_signals() == SIGNALS
    await storage_db.close()
    await storage_db.connect()
    assert await _stored_signals() == SIGNALS


@pg
@pytest.mark.parametrize("bad", ["['1'] * 1000000", "['x']", ["-1"], ["1"] * 129, " " * 17000, {"0": "1"}])
async def test_invalid_retained_data_aborts_upgrade_without_modifying_records(storage_db, bad):
    await _seed_six_migrations(bad)
    with pytest.raises(ValueError, match="public_signals"):
        await storage_db.connect()
    assert not storage_db.is_ready
    async with await _connect() as conn:
        assert (await (await conn.execute("SELECT max(version) FROM schema_migrations")).fetchone())[0] == 6
    assert await _stored_signals() == bad


@pg
async def test_migration_never_executes_a_stored_expression(storage_db, tmp_path):
    marker = tmp_path / "must-not-exist"
    await _seed_six_migrations(f"__import__('pathlib').Path({str(marker)!r}).touch() or ['1']")
    with pytest.raises(ValueError, match="public_signals"):
        await storage_db.connect()
    assert not marker.exists()


@pg
async def test_failed_migration_rolls_back_ddl_and_version_then_can_retry(storage_db, monkeypatch):
    original = database_module._SCHEMA_MIGRATIONS
    monkeypatch.setattr(
        database_module, "_SCHEMA_MIGRATIONS", [*original, "CREATE TABLE must_rollback (n INTEGER); SELECT 1 / 0"]
    )
    with pytest.raises(psycopg.errors.DivisionByZero):
        await storage_db.connect()
    assert not storage_db.is_ready
    async with await _connect() as conn:
        assert (await (await conn.execute("SELECT to_regclass('must_rollback')")).fetchone())[0] is None
        assert (await (await conn.execute("SELECT to_regclass('schema_migrations')")).fetchone())[0] is None
    monkeypatch.setattr(database_module, "_SCHEMA_MIGRATIONS", original)
    await storage_db.connect()
    assert storage_db.is_ready


@pg
@pytest.mark.parametrize(
    "bad", [[], [True], [1], ["01"], ["-1"], ["1e2"], ["1\n"], [str(SCALAR_FIELD)], ["9" * 78], ["1"] * 129, "['1']"]
)
async def test_database_rejects_invalid_signals_from_other_writers(storage_db, bad):
    await storage_db.connect()
    async with storage_db.connection() as conn:
        await _insert_proof(conn, "valid", SIGNALS)
    with pytest.raises(psycopg.errors.CheckViolation):
        async with storage_db.connection() as conn:
            await conn.execute("UPDATE proofs SET public_signals = %s", (Jsonb(bad),))
    assert await _stored_signals("valid") == SIGNALS


@pg
@pytest.mark.parametrize("bad_last_page", [False, True])
async def test_migration_pages_preserve_all_rows_and_rollback_together(storage_db, bad_last_page):
    await _seed_six_migrations(str(SIGNALS))
    async with await _connect() as conn:
        for n in range(1, 206):
            value = "['1'] * 1000000" if bad_last_page and n == 205 else str(SIGNALS)
            await _insert_proof(conn, f"retained-{n:03d}", value)
    if bad_last_page:
        with pytest.raises(ValueError, match="public_signals"):
            await storage_db.connect()
        expected_type, expected_version = "string", 6
    else:
        await storage_db.connect()
        expected_type, expected_version = "array", len(database_module._SCHEMA_MIGRATIONS)
    async with await _connect() as conn:
        rows = await (
            await conn.execute("SELECT jsonb_typeof(public_signals), count(*) FROM proofs GROUP BY 1")
        ).fetchall()
        assert rows == [(expected_type, 206)]
        version = (await (await conn.execute("SELECT max(version) FROM schema_migrations")).fetchone())[0]
        assert version == expected_version


@pg
@pytest.mark.parametrize(
    "damage", ["DELETE FROM schema_migrations WHERE version = 3", "INSERT INTO schema_migrations VALUES (99)"]
)
async def test_unknown_migration_history_fails_closed(storage_db, damage):
    await _seed_six_migrations(str(SIGNALS))
    async with await _connect() as conn:
        await conn.execute(damage)
    with pytest.raises(RuntimeError, match="migration history"):
        await storage_db.connect()
    assert not storage_db.is_ready
