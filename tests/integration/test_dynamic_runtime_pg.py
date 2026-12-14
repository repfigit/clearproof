"""Real PostgreSQL integration tests for Sprint 1 dynamic trust profiles & transfer sessions."""

from __future__ import annotations

import os

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.api.middleware.principal import TenantPrincipalDependency
from src.api.routes import transfer_sessions as sessions_route
from src.api.routes import trust_profiles as profiles_route
from src.auth.principal import Principal
from src.protocol.transfer import Transfer, VerificationContext
from src.services.sanctions_rescreening import SanctionsRescreeningService, SanctionsRescreenRequest
from src.services.transfer_session import CreateTransferSessionRequest, TransferSessionNotFound, TransferSessionService
from src.services.trust_profile import (
    OperatorRuntime,
    TrustProfileNotFound,
    TrustProfileService,
    TrustProfileUpsertRequest,
)
from src.storage.database import SCHEMA_VERSION, Database
from src.storage.pilot import RecordConflict
from tests.unit.test_dynamic_runtime import _build_fixture, _cipher, _fake_prover, _fake_sanctions, _fake_verifier

pytestmark = pytest.mark.skipif(not os.environ.get("DATABASE_URL"), reason="DATABASE_URL is not set")


@pytest.fixture
async def pg_db():
    db = Database(pool_min=1, pool_max=4)
    await db.connect()
    try:
        yield db
    finally:
        await db.close()


async def test_pg_migration_29_and_dynamic_multi_transfer_lifecycle(pg_db):
    # Verify migration 29 (and latest schema) is applied
    async with pg_db.connection() as conn:
        row = await (await conn.execute("SELECT max(version) FROM schema_migrations")).fetchone()
        assert row[0] == SCHEMA_VERSION

    ciph = _cipher()
    fx1 = _build_fixture(with_optional_authorities=True, transfer_id="tx-pg-dynamic-1")
    transfer2 = Transfer.model_validate({**fx1["transfer"].model_dump(mode="json"), "transfer_id": "tx-pg-dynamic-2"})
    context2 = VerificationContext.model_validate(
        {**fx1["context"].model_dump(mode="json"), "transfer_digest": transfer2.digest}
    )

    principal = fx1["principal"]
    prof_svc = TrustProfileService(pg_db, ciph, principal)

    # Create revision 1 and update to revision 2
    r1 = await prof_svc.upsert(TrustProfileUpsertRequest(profile=fx1["profile"]))
    assert r1["revision"] == 1
    with pytest.raises(RecordConflict):
        await prof_svc.upsert(TrustProfileUpsertRequest(profile=fx1["profile"]))
    r2 = await prof_svc.upsert(TrustProfileUpsertRequest(profile=fx1["profile"], expected_revision=1))
    assert r2["revision"] == 2
    with pytest.raises(RecordConflict):
        await prof_svc.upsert(TrustProfileUpsertRequest(profile=fx1["profile"], expected_revision=1))

    rev1, p1 = await prof_svc.read("prof-1", revision=1)
    rev_latest, p_latest = await prof_svc.read("prof-1")
    assert rev1 == 1 and rev_latest == 2 and p1.digest == p_latest.digest

    # Create two distinct dynamic transfer sessions against the same profile without server restart
    sess_svc = TransferSessionService(pg_db, ciph, principal)
    meta1 = await sess_svc.create(
        CreateTransferSessionRequest(
            session_id="pg-sess-1",
            profile_id="prof-1",
            profile_revision=1,
            transfer=fx1["transfer"],
            context=fx1["context"],
            valuation_approval=fx1["valuation_approval"],
            recipient_key_id=fx1["recipient_key_id"],
            pii_base64=fx1["pii_b64"],
            information_approval=fx1["signed_info"],
            idempotency_key="pg-idem-1",
        ),
        now=fx1["now"],
    )
    meta2 = await sess_svc.create(
        CreateTransferSessionRequest(
            session_id="pg-sess-2",
            profile_id="prof-1",
            transfer=transfer2,
            context=context2,
            valuation_approval=fx1["valuation_approval"],
            idempotency_key="pg-idem-2",
        ),
        now=fx1["now"],
    )
    assert meta1["transfer_id"] == "tx-pg-dynamic-1" and meta1["has_authorization_input"] is True
    assert meta2["transfer_id"] == "tx-pg-dynamic-2" and meta2["has_authorization_input"] is False
    assert meta1["transfer_digest"] != meta2["transfer_digest"]

    # Idempotent replay returns exact same metadata; changed request rejects with conflict
    replay = await sess_svc.create(
        CreateTransferSessionRequest(
            session_id="pg-sess-1",
            profile_id="prof-1",
            profile_revision=1,
            transfer=fx1["transfer"],
            context=fx1["context"],
            valuation_approval=fx1["valuation_approval"],
            recipient_key_id=fx1["recipient_key_id"],
            pii_base64=fx1["pii_b64"],
            information_approval=fx1["signed_info"],
            idempotency_key="pg-idem-1",
        ),
        now=fx1["now"],
    )
    assert replay == meta1

    # Resolve targets for both dynamic transfers against one OperatorRuntime
    verifier = _fake_verifier()
    prover = _fake_prover(verifier)
    sanctions = _fake_sanctions(fx1["sanctions"].snapshot.root)
    runtime = OperatorRuntime(
        verifier=verifier,
        prover=prover,
        sanctions=sanctions,
        decision_signer=fx1["decision_signer"],
    )
    t1_auth = await sess_svc.resolve_authorization_target("pg-sess-1", runtime)
    t1_prov = await sess_svc.resolve_proving_target("pg-sess-1", runtime)
    t2_insp = await sess_svc.resolve_inspection_target("pg-sess-2", runtime)
    assert t1_auth.configuration.transfer.transfer_id == "tx-pg-dynamic-1"
    assert t1_prov.configuration.transfer.transfer_id == "tx-pg-dynamic-1"
    assert t2_insp.configuration.transfer.transfer_id == "tx-pg-dynamic-2"
    assert t1_auth.configuration.transfer.digest != t2_insp.configuration.transfer.digest

    screening = SanctionsRescreeningService(pg_db, ciph, principal)
    page = await screening.rescreen(
        SanctionsRescreenRequest(
            idempotency_key="session-screen", page=0, sanctions_addresses=(fx1["transfer"].beneficiary.wallet,)
        ),
        now=fx1["now"],
    )
    assert page["status"] == "completed"
    assert page["hit_session_ids"] == ["pg-sess-1", "pg-sess-2"]
    assert page["totals"]["hit_session_count"] == 2 and page["action_required"]

    # Cross-tenant isolation: another tenant cannot read profile or sessions
    foreign = Principal(
        tenant_id="foreign-tenant",
        actor_id="foreign-actor",
        roles=("tenant:admin", "policy:read", "proof:inspect", "proof:generate", "evidence:decrypt"),
    )
    with pytest.raises(TrustProfileNotFound):
        await TrustProfileService(pg_db, ciph, foreign).read("prof-1")
    with pytest.raises(TransferSessionNotFound):
        await TransferSessionService(pg_db, ciph, foreign).read("pg-sess-1")


async def test_pg_dynamic_routes_http_end_to_end(pg_db, monkeypatch):
    fx = _build_fixture(with_optional_authorities=True, transfer_id="tx-pg-http-1")
    monkeypatch.setattr(sessions_route, "session_time", lambda: fx["now"])

    app = FastAPI()
    app.state.db = pg_db
    app.state.record_cipher = _cipher()
    app.dependency_overrides[TenantPrincipalDependency] = lambda: fx["principal"]
    app.dependency_overrides[profiles_route.pilot_profiles_limiter] = lambda: None
    app.dependency_overrides[sessions_route.pilot_sessions_limiter] = lambda: None
    app.include_router(profiles_route.router)
    app.include_router(sessions_route.router)

    profile_dict = {**fx["profile"].model_dump(mode="json"), "profile_id": "pg-http-prof"}
    with TestClient(app) as client:
        r_prof = client.post("/pilot/profiles", json={"profile": profile_dict})
        assert r_prof.status_code == 200 and r_prof.json()["revision"] == 1

        r_read = client.post("/pilot/profiles/read", json={"profile_id": "pg-http-prof"})
        assert r_read.status_code == 200 and r_read.json()["profile"]["profile_id"] == "pg-http-prof"

        r_sess = client.post(
            "/pilot/sessions",
            json={
                "session_id": "pg-http-sess",
                "profile_id": "pg-http-prof",
                "transfer": fx["transfer"].model_dump(mode="json"),
                "context": fx["context"].model_dump(mode="json"),
                "valuation_approval": fx["valuation_approval"].model_dump(mode="json"),
                "idempotency_key": "pg-http-idem",
            },
        )
        assert r_sess.status_code == 201 and r_sess.json()["transfer_id"] == "tx-pg-http-1"

        r_sread = client.post("/pilot/sessions/read", json={"session_id": "pg-http-sess"})
        assert r_sread.status_code == 200 and r_sread.json()["session_id"] == "pg-http-sess"
