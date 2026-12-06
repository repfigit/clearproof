"""Real PostgreSQL 18 integration tests for Sprint 3 WORM audit ledger & trigger enforcement."""

from __future__ import annotations

import json
import os

import psycopg
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.auth.principal import Principal
from src.services.supervisor_export import SupervisorExportService, verify_supervisor_pack
from src.storage.database import SCHEMA_VERSION, Database
from src.storage.worm_audit import WormAuditAppendRequest, WormAuditLedger
from tests.unit.test_audit_kms_quorum_custody import _cipher, _principal

pytestmark = pytest.mark.skipif(not os.environ.get("DATABASE_URL"), reason="DATABASE_URL is not set")


@pytest.fixture
async def pg_db():
    db = Database(pool_min=1, pool_max=4)
    await db.connect()
    try:
        yield db
    finally:
        await db.close()


async def test_pg_worm_audit_trigger_and_supervisor_pack(pg_db):
    async with pg_db.connection() as conn:
        row = await (await conn.execute("SELECT max(version) FROM schema_migrations")).fetchone()
        assert row[0] == SCHEMA_VERSION

    ciph = _cipher()
    principal_a = _principal("worm-tenant-a")
    principal_b = Principal(
        tenant_id="worm-tenant-b",
        actor_id="auditor-b",
        roles=("events:ingest", "evidence:read", "evidence:decrypt", "evidence:export"),
    )
    ledger_a = WormAuditLedger(pg_db, ciph, principal_a)
    ledger_b = WormAuditLedger(pg_db, ciph, principal_b)

    # Append 3 chained caller-authored entries on tenant A
    e1 = await ledger_a.append(
        WormAuditAppendRequest(
            event_type="external-review-opened",
            transfer_ref="tx-w-1",
            occurred_at=1788650000,
            metadata={"issuer": "did:web:issuer.example"},
        )
    )
    e2 = await ledger_a.append(
        WormAuditAppendRequest(
            event_type="proof-authorized",
            transfer_ref="tx-w-1",
            occurred_at=1788650010,
            metadata={"outcome": "ALLOW", "sar_review_flag": True, "raw_pii": "DO-NOT-EXPORT"},
        )
    )
    e3 = await ledger_a.append(
        WormAuditAppendRequest(
            event_type="bilateral-accepted",
            transfer_ref="tx-w-1",
            occurred_at=1788650020,
            metadata={"peer": "did:web:beneficiary.example"},
        )
    )
    assert (e1["sequence"], e2["sequence"], e3["sequence"]) == (1, 2, 3)
    assert e2["prev_hash"] == e1["entry_hash"] and e3["prev_hash"] == e2["entry_hash"]

    # Database-level WORM trigger MUST reject UPDATE and DELETE directly in PostgreSQL
    async with pg_db.connection() as conn:
        with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
            await conn.execute(
                "UPDATE pilot_worm_audit SET event_type = 'tampered' WHERE tenant_id = %s AND sequence = 1",
                ("worm-tenant-a",),
            )
        await conn.rollback()
        with pytest.raises(psycopg.errors.RaiseException, match="append-only"):
            await conn.execute(
                "DELETE FROM pilot_worm_audit WHERE tenant_id = %s AND sequence = 1",
                ("worm-tenant-a",),
            )
        await conn.rollback()

    # Chain verification (including multi-page) & tenant isolation
    check_a = await ledger_a.verify_chain()
    assert await ledger_a.verify_chain(page_size=2) == check_a
    assert check_a["valid"] is True and check_a["entry_count"] == 3 and check_a["head_hash"] == e3["entry_hash"]
    check_b = await ledger_b.verify_chain()
    assert check_b["valid"] is True and check_b["entry_count"] == 0

    # Export signed FATF supervision pack and verify offline
    signer = Ed25519PrivateKey.from_private_bytes(bytes([65]) * 32)
    pack = await SupervisorExportService(pg_db, ciph, principal_a).export_pack(signer, exported_at=1788650030)
    assert verify_supervisor_pack(pack, signer.public_key()) == {"valid": True, "reasons": []}
    assert pack["supervision_summary"]["entry_count"] == 3
    assert pack["supervision_summary"]["redacted_field_count"] == 2
    assert "DO-NOT-EXPORT" not in json.dumps(pack)
    assert "sar_review_flag" not in json.dumps(pack)
