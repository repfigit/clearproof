"""Real PostgreSQL 18 two-VASP end-to-end bilateral TRP-v3 exchange integration tests."""

from __future__ import annotations

import os

import httpx
import pytest
from fastapi import FastAPI

from src.api.routes import bilateral as bilateral_route
from src.auth.principal import Principal
from src.reconciliation.events import TransferScope
from src.services.bilateral_transport import (
    BilateralReceiverConfig,
    BilateralSenderConfig,
    BilateralSendRequest,
    BilateralTransportService,
)
from src.services.event_ingestion import EventAuthority, EventIngestionService
from src.storage.database import Database
from src.storage.pilot import PilotStore
from tests.unit.test_bilateral_interop import _make_bilateral_bundle
from tests.unit.test_dynamic_runtime import _cipher

pytestmark = pytest.mark.skipif(not os.environ.get("DATABASE_URL"), reason="DATABASE_URL is not set")


@pytest.fixture
async def pg_db():
    db = Database(pool_min=1, pool_max=4)
    await db.connect()
    try:
        yield db
    finally:
        await db.close()


async def test_two_vasp_live_bilateral_exchange_over_pg_and_http(pg_db, monkeypatch):
    b = _make_bilateral_bundle()
    now = b["now"]
    ciph = _cipher()
    monkeypatch.setattr(bilateral_route, "bilateral_time", lambda: now)

    # Two independent tenants (Originator VASP-A and Beneficiary VASP-B) with zero shared secrets
    principal_a = Principal(
        tenant_id=b["transfer"].tenant_id,
        actor_id="vasp-a-ops",
        roles=("proof:generate", "events:ingest", "evidence:decrypt", "evidence:read"),
    )
    principal_b = Principal(
        tenant_id="vasp-b-tenant",
        actor_id="vasp-b-ops",
        roles=("events:ingest", "evidence:decrypt", "evidence:read"),
    )

    # Retain VASP-A's authorized proof & receipt in PostgreSQL
    store_a = PilotStore(pg_db, ciph, principal_a)
    receipt_body = {k: v for k, v in b["receipt"].items() if k != "receipt_id"}
    async with store_a.transaction() as tx:
        await tx.put("proof", b["receipt"]["proof_id"], b["record"], expected_revision=None)
        await tx.put("receipt", b["receipt_id"], receipt_body, expected_revision=None)

    auth_a = EventAuthority(
        tenant_id=principal_a.tenant_id,
        chain_id=b["context"].deployment_chain_id,
        registry_address=b["context"].deployment_address,
        source_id="trp-v3-out",
        actors=(principal_a.actor_id,),
        dimensions=("counterparty",),
        methods=("bilateral",),
        valid_from=now - 100,
        valid_until=now + 3600,
    )
    auth_b = EventAuthority(
        tenant_id=principal_b.tenant_id,
        chain_id=b["context"].deployment_chain_id,
        registry_address=b["context"].deployment_address,
        source_id="trp-v3-in",
        actors=(principal_b.actor_id,),
        dimensions=("counterparty",),
        methods=("bilateral",),
        valid_from=now - 100,
        valid_until=now + 3600,
    )
    events_a = EventIngestionService(pg_db, ciph, principal_a, authorities=(auth_a,))
    events_b = EventIngestionService(pg_db, ciph, principal_b, authorities=(auth_b,))

    # Boot Beneficiary VASP-B's FastAPI node backed by real PostgreSQL
    receiver_cfg = BilateralReceiverConfig(
        recipient_did=b["recipient_did"],
        signing_key=b["recipient_sign_key"],
        peer_trust=b["receiver_trust"],
        transfer=b["transfer"],
        context=b["context"],
        decision_trust=b["decision_trust"],
        information_trust=b["information_trust"],
        recipient_trust=b["recipient_trust"],
        private_keys={b["recipient_key_id"]: b["recipient_hpke_priv"]},
        source_id="trp-v3-in",
        events=events_b,
    )
    app_b = FastAPI()
    app_b.state.bilateral_receivers = {b["recipient_did"]: receiver_cfg}
    app_b.dependency_overrides[bilateral_route.pilot_bilateral_receive_limiter] = lambda: None
    app_b.include_router(bilateral_route.router)

    # Originator VASP-A sends over HTTP TRP-v3 to VASP-B and persists verified signed outcome
    scope_a = TransferScope(
        tenant_id=principal_a.tenant_id,
        transfer_id=b["transfer"].transfer_id,
        chain_id=b["context"].deployment_chain_id,
        registry_address=b["context"].deployment_address,
    )
    sender_cfg = BilateralSenderConfig(
        sender_did=b["sender_did"],
        signing_key=b["sender_key"],
        peer_trust=b["sender_trust"],
        source_id="trp-v3-out",
        scope=scope_a,
        http_transport=httpx.ASGITransport(app=app_b),
    )

    delivery = await BilateralTransportService(events_a, sender_cfg).send(
        BilateralSendRequest(
            receipt_id=b["receipt_id"],
            delivery_id="pg-two-vasp-1",
            source_sequence=1,
            recipient_did=b["recipient_did"],
        ),
        now=now,
    )
    assert delivery["outcome"] == "accepted"
    assert delivery["responder_did"] == b["recipient_did"]
    assert delivery["source_authenticity"] == "signed-bilateral-trp-v3"

    # Both independent tenants now hold durable encrypted counterparty events in PostgreSQL
    timeline_a = await events_a.investigate(scope_a, now=now)
    scope_b = TransferScope(
        tenant_id=principal_b.tenant_id,
        transfer_id=b["transfer"].transfer_id,
        chain_id=b["context"].deployment_chain_id,
        registry_address=b["context"].deployment_address,
    )
    timeline_b = await events_b.investigate(scope_b, now=now)
    assert timeline_a.states["counterparty"] == "accepted"
    assert timeline_b.states["counterparty"] == "accepted"
