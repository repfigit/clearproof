"""Unit tests for Cycle 2 Sprint 1:
- Migration 32 BilateralReplayStore + BilateralReceiverService durable replay
- Declarative PILOT_BILATERAL_RECEIVERS, discovery opt-in, PILOT_EVIDENCE_RECIPIENTS, select_pilot_backend
- ProofJobWorker serve() KMS + PILOT_RUNTIME_CONFIG merging + duplicate detection
- POST /pilot/policy/activate, POST /pilot/evidence/export, GET /pilot/proof/jobs,
  GET /pilot/roots/quorum-status, expanded GET /pilot/readiness/{capability}/{target_id}.
"""

from __future__ import annotations

import json
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.adapters.custody_webhook import CustodyWebhookBinding, CustodyWebhookVerifier
from src.api.middleware.auth import JWTAuthDependency
from src.api.middleware.principal import TenantPrincipalDependency
from src.api.routes import audit as audit_route
from src.api.routes import policy as policy_route
from src.api.routes import proof_jobs as jobs_route
from src.api.routes import readiness as readiness_route
from src.api.routes import roots_quorum as quorum_route
from src.api.routes.custody import CustodyIntegrationRuntime
from src.api.runtime_bootstrap import (
    load_bilateral_endpoints,
    load_declarative_bilateral_receivers,
    load_declarative_bilateral_senders,
    load_declarative_runtimes,
    load_evidence_recipients,
)
from src.auth.principal import Principal
from src.protocol.bridges.trp_pilot import BilateralProtocolError, build_trp_pilot_payload, sign_bilateral_request
from src.protocol.root_quorum import RootQuorumPolicy
from src.protocol.root_snapshot import RootAuthority
from src.prover import proof_job_worker
from src.reconciliation.events import TransferScope
from src.services.bilateral_transport import BilateralReceiverConfig, BilateralReceiverService, BilateralSenderConfig
from src.services.evidence_export import EvidenceRecipient
from src.services.proof_jobs import ProofJobService
from src.services.trust_profile import OperatorRuntime
from src.storage.bilateral_replay import BilateralReplayStore
from src.storage.key_provider import LocalKeyringProvider
from src.storage.keyring import KeyRing, KeyVersion
from src.storage.pilot import RecordConflict
from src.storage.pilot_cipher import RecordCipher, RecordIntegrityError
from src.storage.proof_jobs import ProofJobError, ProofJobQueue
from tests.unit.test_bilateral_interop import _make_bilateral_bundle

ALL_ROLES = (
    "tenant:admin",
    "policy:read",
    "policy:approve",
    "policy:activate",
    "proof:generate",
    "evidence:read",
    "evidence:decrypt",
    "evidence:export",
    "events:ingest",
    "usage:read",
)


def _principal(tenant_id: str = "vasp-a") -> Principal:
    return Principal(tenant_id=tenant_id, actor_id="ops-1", roles=ALL_ROLES)


def _fake_db(fetchone_seq=None, fetchall_seq=None, *, ready: bool = True):
    fetchone_iter = iter(fetchone_seq or [])
    fetchall_iter = iter(fetchall_seq or [])
    cursor = AsyncMock()
    cursor.execute = AsyncMock()
    cursor.fetchone = AsyncMock(side_effect=lambda: next(fetchone_iter, None))
    cursor.fetchall = AsyncMock(side_effect=lambda: next(fetchall_iter, []))

    @asynccontextmanager
    async def cursor_ctx(*_a, **_kw):
        yield cursor

    @asynccontextmanager
    async def tx_ctx():
        yield

    conn = MagicMock()
    conn.cursor = cursor_ctx
    conn.transaction = tx_ctx

    @asynccontextmanager
    async def conn_ctx():
        yield conn

    db = MagicMock()
    db.is_ready = ready
    db.connection = conn_ctx
    return db, cursor


def _cipher() -> RecordCipher:
    ring = KeyRing(KeyVersion("v1", bytes.fromhex("ab" * 32), 0))
    return RecordCipher(ring, key_provider=LocalKeyringProvider(ring))


# ---------------------------------------------------------------------------
# 1. BilateralReplayStore & durable BilateralReceiverService replay
# ---------------------------------------------------------------------------


async def test_bilateral_replay_store_validation_and_queries():
    db, _ = _fake_db(
        fetchone_seq=[
            (1,),
            None,
            ("did:web:a.example", "c" * 64, '{"ok":true}'),
            None,
            ("a" * 64,),
            None,
            ("did:web:a.example", "c" * 64, '{"ok":true}'),
        ]
    )
    store = BilateralReplayStore(db)
    assert await store.is_seen("did:web:b.example", "a" * 64) is True
    assert await store.is_seen("did:web:b.example", "b" * 64) is False
    cached = await store.get_cached_response("did:web:b.example", "a" * 64)
    assert cached == {"sender_did": "did:web:a.example", "request_digest": "c" * 64, "response_json": '{"ok":true}'}
    assert await store.get_cached_response("did:web:b.example", "b" * 64) is None
    assert (
        await store.claim(
            "did:web:b.example",
            "a" * 64,
            sender_did="did:web:a.example",
            received_at=100,
            request_digest="c" * 64,
            response_json='{"ok":true}',
        )
        is True
    )
    assert await store.claim("did:web:b.example", "a" * 64, sender_did="did:web:a.example", received_at=101) is False

    with pytest.raises(ValueError, match="recipient_did"):
        await store.is_seen("", "a" * 64)
    with pytest.raises(ValueError, match="request_id"):
        await store.is_seen("did:web:b.example", "bad")
    with pytest.raises(ValueError, match="sender_did"):
        await store.claim("did:web:b.example", "a" * 64, sender_did="", received_at=100)
    with pytest.raises(ValueError, match="received_at"):
        await store.claim("did:web:b.example", "a" * 64, sender_did="did:web:a.example", received_at=-1)
    with pytest.raises(ValueError, match="request_digest"):
        await store.claim(
            "did:web:b.example", "a" * 64, sender_did="did:web:a.example", received_at=100, request_digest="not-hex"
        )
    with pytest.raises(ValueError, match="response_json"):
        await store.claim(
            "did:web:b.example", "a" * 64, sender_did="did:web:a.example", received_at=100, response_json=""
        )


async def test_bilateral_receiver_uses_durable_replay_store():
    from src.protocol.canonical import record_digest

    b = _make_bilateral_bundle()
    payload = build_trp_pilot_payload(b["record"], b["receipt"])
    req = sign_bilateral_request(
        payload,
        sender_did=b["sender_did"],
        recipient_did=b["recipient_did"],
        sent_at=b["now"],
        signing_key=b["sender_key"],
    )
    retry_binding = record_digest(
        "clearproof/bilateral-retry-binding/v3",
        {
            "sender_did": b["sender_did"],
            "recipient_did": b["recipient_did"],
            "request_id": req.request_id,
            "receipt_id": b["receipt_id"],
        },
    )

    # First call: cache miss -> claim_or_get returns (True, None) -> succeeds
    replay_store = MagicMock(spec=BilateralReplayStore)
    replay_store.get_cached_response = AsyncMock(return_value=None)
    replay_store.claim_or_get = AsyncMock(return_value=(True, None))
    cfg = BilateralReceiverConfig(
        recipient_did=b["recipient_did"],
        signing_key=b["recipient_sign_key"],
        peer_trust=b["receiver_trust"],
        decision_trust=b["decision_trust"],
        information_trust=b["information_trust"],
        recipient_trust=b["recipient_trust"],
        private_keys={b["recipient_key_id"]: b["recipient_hpke_priv"]},
        source_id="trp-recv",
        transfers_by_digest={b["transfer"].digest: (b["transfer"], b["context"])},
        replay_store=replay_store,
    )
    svc = BilateralReceiverService(cfg)
    resp = await svc.receive(req, now=b["now"])
    assert resp.outcome == "accepted"
    resp_json = resp.canonical_bytes().decode("utf-8")

    # Second call: exact authenticated retry recovers the exact persisted signed response from cache
    # — even AFTER receipt["expires_at"] has passed!
    replay_store.get_cached_response = AsyncMock(
        return_value={"sender_did": b["sender_did"], "request_digest": retry_binding, "response_json": resp_json}
    )
    expired_retry_now = b["receipt"]["expires_at"] + 60
    expired_retry_req = sign_bilateral_request(
        payload,
        sender_did=b["sender_did"],
        recipient_did=b["recipient_did"],
        sent_at=expired_retry_now,
        signing_key=b["sender_key"],
    )
    recovered = await svc.receive(expired_retry_req, now=expired_retry_now)
    assert recovered == resp

    # Cached row hit when payload lacks string receipt_id (early_binding is None) -> rejected
    no_rid_req = sign_bilateral_request(
        {"profile": "clearproof-trp-pilot-v3"},
        sender_did=b["sender_did"],
        recipient_did=b["recipient_did"],
        sent_at=b["now"],
        signing_key=b["sender_key"],
    )
    with pytest.raises(BilateralProtocolError, match="Duplicate bilateral request_id replay rejected"):
        await svc.receive(no_rid_req, now=b["now"])

    # Third call: mismatched or legacy (response_json=None) or corrupted cached row rejects replay
    for bad_cached in (
        {"sender_did": b["sender_did"], "request_digest": "0" * 64, "response_json": resp_json},
        {"sender_did": b["sender_did"], "request_digest": retry_binding, "response_json": None},
        {"sender_did": b["sender_did"], "request_digest": retry_binding, "response_json": "{bad-json"},
    ):
        replay_store.get_cached_response = AsyncMock(return_value=bad_cached)
        with pytest.raises(BilateralProtocolError, match="Duplicate bilateral request_id replay rejected"):
            await svc.receive(req, now=b["now"])

    # Fourth call: concurrent race where get_cached_response is None but claim_or_get hits conflict
    replay_store.get_cached_response = AsyncMock(return_value=None)
    replay_store.claim_or_get = AsyncMock(
        return_value=(
            False,
            {"sender_did": b["sender_did"], "request_digest": retry_binding, "response_json": resp_json},
        )
    )
    assert await svc.receive(req, now=b["now"]) == resp
    replay_store.claim_or_get = AsyncMock(return_value=(False, None))
    with pytest.raises(BilateralProtocolError, match="Duplicate bilateral request_id replay rejected"):
        await svc.receive(req, now=b["now"])

    # Recipient DID mismatch is rejected BEFORE resolver or replay cache access
    wrong_recipient_req = sign_bilateral_request(
        payload,
        sender_did=b["sender_did"],
        recipient_did="did:web:other.example",
        sent_at=b["now"],
        signing_key=b["sender_key"],
    )
    with pytest.raises(BilateralProtocolError, match="recipient DID mismatch"):
        await svc.receive(wrong_recipient_req, now=b["now"])


# ---------------------------------------------------------------------------
# 2. Declarative bootstrap: receivers, discovery opt-in, evidence recipients, native backend
# ---------------------------------------------------------------------------


async def test_declarative_bilateral_receivers_senders_and_evidence_recipients():
    b = _make_bilateral_bundle()
    # Empty env returns {}
    assert load_declarative_bilateral_receivers(None, {}) == {}
    assert load_evidence_recipients({}) == {}

    # Sender with enable_discovery=True wires DiscoveryClient
    sender_env = {
        "PILOT_BILATERAL_SENDERS": json.dumps(
            {
                "senders": [
                    {
                        "tenant_id": "vasp-a",
                        "sender_did": b["sender_did"],
                        "signing_key_hex": b["sender_key"].private_bytes_raw().hex(),
                        "source_id": "trp-out",
                        "peers": [b["recipient_peer"].model_dump(mode="json")],
                        "enable_discovery": True,
                    }
                ]
            }
        )
    }
    senders = load_declarative_bilateral_senders(sender_env)
    assert senders["vasp-a"].discovery_client is not None

    # Declarative receiver with durable replay + transfers
    db, _ = _fake_db()
    receiver_spec = {
        "recipient_did": b["recipient_did"],
        "signing_key_hex": b["recipient_sign_key"].private_bytes_raw().hex(),
        "source_id": "trp-in",
        "peers": [b["sender_peer"].model_dump(mode="json")],
        "decision_authorities": [a.model_dump(mode="json") for a in b["decision_trust"]._keys.values()],
        "information_authorities": [a.model_dump(mode="json") for a in b["information_trust"]._keys.values()],
        "recipient_authorities": [a.model_dump(mode="json") for a in b["recipient_trust"]._keys.values()],
        "private_keys_hex": {b["recipient_key_id"]: b["recipient_hpke_priv"].hex()},
        "transfers": [
            {
                "transfer": b["transfer"].model_dump(mode="json"),
                "context": b["context"].model_dump(mode="json"),
            }
        ],
        "use_durable_replay": True,
    }
    recv_env = {"PILOT_BILATERAL_RECEIVERS": json.dumps({"receivers": [receiver_spec]})}
    receivers = load_declarative_bilateral_receivers(db, recv_env)
    assert b["recipient_did"] in receivers
    assert isinstance(receivers[b["recipient_did"]].replay_store, BilateralReplayStore)
    assert receivers[b["recipient_did"]].seen_request_ids is None

    # Without db or with use_durable_replay=False fails closed (durable ack recovery required)
    with pytest.raises(ValueError, match="durable PostgreSQL replay storage"):
        load_declarative_bilateral_receivers(None, recv_env)

    # No transfers -> transfers_by_digest is None; use_durable_replay=False rejected
    no_tx_spec = {**receiver_spec, "transfers": [], "use_durable_replay": True}
    receivers_no_tx = load_declarative_bilateral_receivers(
        db, {"PILOT_BILATERAL_RECEIVERS": json.dumps({"receivers": [no_tx_spec]})}
    )
    assert receivers_no_tx[b["recipient_did"]].transfers_by_digest is None
    assert isinstance(receivers_no_tx[b["recipient_did"]].replay_store, BilateralReplayStore)
    with pytest.raises(ValueError, match="use_durable_replay=true"):
        load_declarative_bilateral_receivers(
            db,
            {"PILOT_BILATERAL_RECEIVERS": json.dumps({"receivers": [{**receiver_spec, "use_durable_replay": False}]})},
        )

    # Duplicate receiver DID rejected
    with pytest.raises(ValueError, match="Duplicate bilateral receiver DID"):
        load_declarative_bilateral_receivers(
            db, {"PILOT_BILATERAL_RECEIVERS": json.dumps({"receivers": [receiver_spec, receiver_spec]})}
        )

    # Bad HPKE private key length rejected
    bad_key_spec = {**receiver_spec, "private_keys_hex": {"k1": "aa" * 16}}
    with pytest.raises(ValueError, match="32 bytes"):
        load_declarative_bilateral_receivers(
            db, {"PILOT_BILATERAL_RECEIVERS": json.dumps({"receivers": [bad_key_spec]})}
        )

    # load_bilateral_endpoints loads declarative receivers without factory
    merged_senders, merged_receivers = await load_bilateral_endpoints(db, _cipher(), {**sender_env, **recv_env})
    assert "vasp-a" in merged_senders and b["recipient_did"] in merged_receivers

    # Evidence recipients declarative loader
    rev_pub = X25519PrivateKey.from_private_bytes(bytes([7]) * 32).public_key().public_bytes_raw().hex()
    rec_payload = {
        "tenant_id": "vasp-a",
        "reviewer_id": "reg-1",
        "public_key": rev_pub,
        "not_before": 100,
        "not_after": 9999999999,
    }
    rec_map = load_evidence_recipients({"PILOT_EVIDENCE_RECIPIENTS": json.dumps({"recipients": [rec_payload]})})
    assert ("vasp-a", "reg-1") in rec_map
    with pytest.raises(ValueError, match="Duplicate evidence recipient"):
        load_evidence_recipients({"PILOT_EVIDENCE_RECIPIENTS": json.dumps({"recipients": [rec_payload, rec_payload]})})


def test_declarative_runtime_calls_select_pilot_backend():
    fake_prover = MagicMock()
    fake_prover.verifier = MagicMock()
    fake_native = MagicMock()
    fake_native.verifier = fake_prover.verifier
    cfg = {
        "runtimes": [
            {
                "tenant_id": "vasp-a",
                "artifacts_dir": "/tmp/a",
                "trusted_digest": "a" * 64,
                "bundle_path": "/tmp/b.cjs",
                "bundle_sha256": "b" * 64,
                "node_path": "/usr/bin/node",
                "enable_prover": True,
            }
        ]
    }
    with (
        patch("src.api.runtime_bootstrap.PilotProver.load", return_value=fake_prover),
        patch("src.api.runtime_bootstrap.select_pilot_backend", return_value=fake_native) as select_mock,
    ):
        runtimes = load_declarative_runtimes({"PILOT_RUNTIME_CONFIG": json.dumps(cfg)})
        select_mock.assert_called_once_with(fake_prover)
        assert runtimes["vasp-a"].prover is fake_native


# ---------------------------------------------------------------------------
# 3. ProofJobWorker serve() KMS + declarative runtime merge & duplicate check
# ---------------------------------------------------------------------------


async def test_proof_job_worker_serve_loads_kms_and_declarative_runtimes():
    fake_db = MagicMock()
    fake_db.connect = AsyncMock()
    fake_db.close = AsyncMock()
    ring = KeyRing(KeyVersion("v1", bytes.fromhex("11" * 32), 0))
    provider = LocalKeyringProvider(ring)
    decl_rt = MagicMock(spec=OperatorRuntime)
    fact_rt = MagicMock(spec=OperatorRuntime)

    async def fast_run(self, stop):
        stop.set()

    with (
        patch("src.storage.keyring.load_keyring", return_value=ring),
        patch("src.storage.key_provider.load_key_provider_from_env", return_value=provider) as kms_mock,
        patch("src.api.runtime_bootstrap.load_declarative_runtimes", return_value={"vasp-a": decl_rt}),
        patch("src.storage.database.Database", return_value=fake_db),
        patch("src.services.proving_configuration.load_proving_targets", AsyncMock(return_value={})),
        patch("src.api.target_configuration.load_operator_runtimes", AsyncMock(return_value={"vasp-b": fact_rt})),
        patch.object(proof_job_worker.ProofJobWorker, "run", fast_run),
    ):
        await proof_job_worker.serve()
        kms_mock.assert_called_once_with(ring)

    # Duplicate tenant across PILOT_RUNTIME_CONFIG and factory fails closed
    with (
        patch("src.storage.keyring.load_keyring", return_value=ring),
        patch("src.storage.key_provider.load_key_provider_from_env", return_value=None),
        patch("src.api.runtime_bootstrap.load_declarative_runtimes", return_value={"vasp-a": decl_rt}),
        patch("src.storage.database.Database", return_value=fake_db),
        patch("src.services.proving_configuration.load_proving_targets", AsyncMock(return_value={})),
        patch("src.api.target_configuration.load_operator_runtimes", AsyncMock(return_value={"vasp-a": fact_rt})),
        pytest.raises(RuntimeError, match="Duplicate runtime"),
    ):
        await proof_job_worker.serve()


# ---------------------------------------------------------------------------
# 4. Control Plane Routes: policy/activate, evidence/export, GET proof/jobs,
#    GET roots/quorum-status, expanded readiness
# ---------------------------------------------------------------------------


def _build_route_app(router, *, principal: Principal | None = None, **state):
    app = FastAPI()
    app.include_router(router)
    p = principal or _principal()
    app.dependency_overrides[JWTAuthDependency] = lambda: {"sub": p.actor_id, "tenant_id": p.tenant_id}
    app.dependency_overrides[TenantPrincipalDependency] = lambda: p
    for key, val in state.items():
        setattr(app.state, key, val)
    return app


def test_policy_activate_route_success_and_errors():
    db, _ = _fake_db()
    app = _build_route_app(policy_route.router, db=db, record_cipher=_cipher())
    client = TestClient(app)

    # Invalid JSON -> 422
    assert client.post("/pilot/policy/activate", content=b"{").status_code == 422

    body = {"activation": {"policy_digest": "a" * 64}, "idempotency_key": "act-1"}
    with patch.object(
        policy_route.PolicyActivationService,
        "activate",
        AsyncMock(
            return_value={"scope_digest": "b" * 64, "policy_digest": "a" * 64, "revision": 1, "activated_at": 100}
        ),
    ):
        r = client.post("/pilot/policy/activate", json=body)
        assert r.status_code == 200
        assert r.json()["revision"] == 1

    with patch.object(policy_route.PolicyActivationService, "activate", AsyncMock(side_effect=RecordConflict("dup"))):
        assert client.post("/pilot/policy/activate", json=body).status_code == 409

    with patch.object(policy_route.PolicyActivationService, "activate", AsyncMock(side_effect=ValueError("expired"))):
        assert client.post("/pilot/policy/activate", json=body).status_code == 422


def test_evidence_export_route_success_and_errors():
    db, _ = _fake_db()
    rev_pub = X25519PrivateKey.from_private_bytes(bytes([8]) * 32).public_key().public_bytes_raw().hex()
    recipient = EvidenceRecipient(
        tenant_id="vasp-a", reviewer_id="rev-1", public_key=rev_pub, not_before=100, not_after=9999999999
    )
    app = _build_route_app(
        audit_route.evidence_router,
        db=db,
        record_cipher=_cipher(),
        evidence_recipients={("vasp-a", "rev-1"): recipient},
    )
    client = TestClient(app)

    assert client.post("/pilot/evidence/export?x=1", json={}).status_code == 422
    assert client.post("/pilot/evidence/export", content=b"{").status_code == 422
    assert (
        client.post("/pilot/evidence/export", json={"receipt_id": "a" * 64, "reviewer_id": "missing"}).status_code
        == 404
    )

    req_body = {"receipt_id": "a" * 64, "reviewer_id": "rev-1"}
    with patch.object(audit_route.EvidenceExportService, "export", AsyncMock(return_value=b"hpke-bundle")):
        r = client.post("/pilot/evidence/export", json=req_body)
        assert r.status_code == 200
        data = r.json()
        assert data["schema_version"] == "clearproof-encrypted-evidence-export-v1"
        assert data["bundle_size"] == len(b"hpke-bundle")

    with patch.object(audit_route.EvidenceExportService, "export", AsyncMock(side_effect=ValueError("missing"))):
        assert client.post("/pilot/evidence/export", json=req_body).status_code == 422

    with patch.object(
        audit_route.EvidenceExportService, "export", AsyncMock(side_effect=RecordIntegrityError("tampered"))
    ):
        assert client.post("/pilot/evidence/export", json=req_body).status_code == 503


async def test_proof_jobs_list_storage_service_and_route():
    row = {
        "job_id": "a" * 64,
        "status": "completed",
        "attempts": 1,
        "created_at": 1000,
        "expires_at": 1300,
        "last_error": None,
    }
    db, _ = _fake_db(fetchall_seq=[[row], [row]])
    cipher = _cipher()
    queue = ProofJobQueue(db, cipher)
    principal = _principal()
    listed = await queue.list_jobs(principal, limit=10)
    assert listed == [row]
    with pytest.raises(ProofJobError, match="invalid_limit"):
        await queue.list_jobs(principal, limit=0)

    svc = ProofJobService(db, cipher, {}, runtimes={})
    res = await svc.list_jobs(principal)
    assert res["schema_version"] == "clearproof-proof-job-list-v1"
    assert res["jobs"] == [row]

    # Route GET /pilot/proof/jobs
    db2, _ = _fake_db(fetchall_seq=[[row]])
    app = _build_route_app(jobs_route.router, db=db2, record_cipher=cipher, pilot_proving_targets={}, pilot_runtimes={})
    client = TestClient(app)
    r = client.get("/pilot/proof/jobs")
    assert r.status_code == 200
    assert r.json()["jobs"] == [row]

    with patch.object(jobs_route.ProofJobService, "list_jobs", AsyncMock(side_effect=RuntimeError("boom"))):
        assert client.get("/pilot/proof/jobs").status_code == 503


def test_roots_quorum_status_route():
    op = Ed25519PrivateKey.from_private_bytes(b"\x01" * 32)
    policy = RootQuorumPolicy(
        tenant_id="vasp-a",
        chain_id=11155111,
        registry_address="0x" + "9" * 40,
        kind="sanctions-root",
        threshold=1,
        max_staleness_seconds=600,
        authorities=(
            RootAuthority(
                public_key=op.public_key().public_bytes_raw().hex(),
                tenant_id="vasp-a",
                chain_id=11155111,
                registry_address="0x" + "9" * 40,
                kinds=("sanctions-root",),
                not_before=100,
                not_after=9999999999,
            ),
        ),
    )
    db, _ = _fake_db()
    cipher = _cipher()
    app = _build_route_app(
        quorum_route.router,
        db=db,
        record_cipher=cipher,
        root_quorum_policies={("vasp-a", "sanctions-root"): policy},
    )
    client = TestClient(app)

    assert client.get("/pilot/roots/quorum-status?foo=bar").status_code == 422

    # Missing policy config -> 503
    app_no_pol = _build_route_app(quorum_route.router, db=db, record_cipher=cipher)
    assert TestClient(app_no_pol).get("/pilot/roots/quorum-status").status_code == 503

    # Missing DB / cipher -> 503
    app_no_db = _build_route_app(
        quorum_route.router, db=None, record_cipher=cipher, root_quorum_policies={("vasp-a", "sanctions-root"): policy}
    )
    assert TestClient(app_no_db).get("/pilot/roots/quorum-status").status_code == 503
    app_no_cipher = _build_route_app(
        quorum_route.router, db=db, record_cipher=None, root_quorum_policies={("vasp-a", "sanctions-root"): policy}
    )
    with patch("src.api.routes.roots_quorum.require_record_cipher", side_effect=RuntimeError("no cipher")):
        assert TestClient(app_no_cipher).get("/pilot/roots/quorum-status").status_code == 503

    # Success with retained head + durable halt flag (and ignores other root kinds)
    fake_tx = MagicMock()
    fake_tx.record_ids = AsyncMock(return_value=["a" * 64, "b" * 64])

    async def fake_read(kind, record_id):
        if kind == "root-quorum" and record_id == "a" * 64:
            return SimpleNamespace(
                revision=2,
                value={
                    "snapshot": {
                        "kind": "sanctions-root",
                        "chain_id": 11155111,
                        "registry_address": "0x" + "9" * 40,
                        "root": "12345",
                        "issued_at": 1000,
                        "expires_at": 2000,
                    }
                },
            )
        if kind == "root-quorum" and record_id == "b" * 64:
            return SimpleNamespace(
                revision=1,
                value={"snapshot": {"kind": "issuer-root", "root": "99999", "issued_at": 1000, "expires_at": 2000}},
            )
        if kind == "root-quorum-halt":
            return SimpleNamespace(revision=1, value={"halted": True})
        return None

    fake_tx.read = AsyncMock(side_effect=fake_read)

    @asynccontextmanager
    async def tx_ctx():
        yield fake_tx

    with patch.object(quorum_route.PilotStore, "transaction", return_value=tx_ctx()):
        r = client.get("/pilot/roots/quorum-status")
        assert r.status_code == 200
        body = r.json()
        assert body["schema_version"] == "clearproof-root-quorum-status-v1"
        assert body["policies"][0]["halted"] is True
        assert len(body["policies"][0]["heads"]) == 1
        assert body["policies"][0]["heads"][0]["revision"] == 2


def test_expanded_readiness_capabilities(tmp_path):
    from src.registry.pilot_sanctions import PilotSanctionsTree

    ring = KeyRing(KeyVersion("v1", bytes.fromhex("ab" * 32), 0))
    provider = LocalKeyringProvider(ring)
    cipher = RecordCipher(ring, key_provider=provider)
    b = _make_bilateral_bundle()
    scope = TransferScope(tenant_id="vasp-a", transfer_id="tx-1", chain_id="11155111", registry_address="0x" + "9" * 40)
    custody_rt = CustodyIntegrationRuntime(
        integration_id="bitgo-1",
        verifier=CustodyWebhookVerifier(scheme="hmac-sha256", key_bytes=b"\x01" * 32),
        binding=CustodyWebhookBinding(
            provider="bitgo",
            scope=scope,
            source_id="bitgo-src",
            provider_transfer_id="bg-1",
            asset_id="eip155:11155111/slip44:60",
        ),
    )
    op = Ed25519PrivateKey.from_private_bytes(b"\x02" * 32)
    quorum_pol = RootQuorumPolicy(
        tenant_id="vasp-a",
        chain_id=11155111,
        registry_address="0x" + "9" * 40,
        kind="sanctions-root",
        threshold=1,
        max_staleness_seconds=600,
        authorities=(
            RootAuthority(
                public_key=op.public_key().public_bytes_raw().hex(),
                tenant_id="vasp-a",
                chain_id=11155111,
                registry_address="0x" + "9" * 40,
                kinds=("sanctions-root",),
                not_before=100,
                not_after=9999999999,
            ),
        ),
    )
    import hashlib

    wasm_file = tmp_path / "pilot_compliance.wasm"
    zkey_file = tmp_path / "pilot_compliance.zkey"
    wasm_file.write_bytes(b"wasm")
    zkey_file.write_bytes(b"zkey")
    manifest = SimpleNamespace(
        wasm=SimpleNamespace(filename=wasm_file.name, size=4, sha256=hashlib.sha256(b"wasm").hexdigest()),
        proving_key=SimpleNamespace(filename=zkey_file.name, size=4, sha256=hashlib.sha256(b"zkey").hexdigest()),
    )
    fake_verifier = SimpleNamespace(node=Path(sys.executable), artifacts=SimpleNamespace(manifest=manifest))
    fake_prover = MagicMock(spec=readiness_route.PilotProver)
    fake_prover.root = tmp_path
    fake_prover.verifier = fake_verifier
    sanctions_tree = PilotSanctionsTree([])
    runtime_ok = OperatorRuntime(verifier=fake_verifier, prover=fake_prover, sanctions=sanctions_tree)
    sender_cfg = BilateralSenderConfig(
        sender_did=b["sender_did"],
        signing_key=b["sender_key"],
        peer_trust=b["sender_trust"],
        source_id="trp-out",
    )
    recv_cfg = BilateralReceiverConfig(
        recipient_did=b["recipient_did"],
        signing_key=b["recipient_sign_key"],
        peer_trust=b["receiver_trust"],
        decision_trust=b["decision_trust"],
        information_trust=b["information_trust"],
        recipient_trust=b["recipient_trust"],
        private_keys={b["recipient_key_id"]: b["recipient_hpke_priv"]},
        source_id="trp-in",
        transfer=b["transfer"].model_copy(update={"tenant_id": "vasp-a"}),
        context=b["context"],
    )

    def make_req(**state_kwargs):
        return SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(**state_kwargs)))

    principal = _principal()
    req_full = make_req(
        pilot_runtimes={"vasp-a": runtime_ok},
        key_provider=provider,
        bilateral_senders={"vasp-a": sender_cfg},
        bilateral_receivers={b["recipient_did"]: recv_cfg},
        custody_integrations={("vasp-a", "bitgo-1"): custody_rt},
        root_quorum_policies={("vasp-a", "sanctions-root"): quorum_pol},
    )

    # All happy paths pass without raising
    readiness_route.check_target(req_full, principal, "runtime", "default", 1000)
    readiness_route.check_target(req_full, principal, "runtime", "prover", 1000)
    readiness_route.check_target(req_full, principal, "kms", "active", 1000)
    readiness_route.check_target(req_full, principal, "kms", provider.provider_id, 1000)
    readiness_route.check_target(req_full, principal, "bilateral", "sender", 1000)
    readiness_route.check_target(req_full, principal, "bilateral", "receiver", 1000)
    readiness_route.check_target(req_full, principal, "custody", "bitgo-1", 1000)
    readiness_route.check_target(req_full, principal, "quorum", "sanctions-root", 1000)

    # Error branches
    empty_req = make_req()
    for cap, tid in [
        ("runtime", "default"),
        ("kms", "active"),
        ("bilateral", "sender"),
        ("bilateral", "receiver"),
        ("bilateral", "other"),
        ("custody", "bitgo-1"),
        ("quorum", "sanctions-root"),
    ]:
        with pytest.raises(ValueError):
            readiness_route.check_target(empty_req, principal, cap, tid, 1000)

    # Runtime without prover fails target_id="prover"; runtime with non-executable node fails
    no_prover_req = make_req(pilot_runtimes={"vasp-a": OperatorRuntime(verifier=fake_verifier, prover=None)})
    with pytest.raises(ValueError, match="prover"):
        readiness_route.check_target(no_prover_req, principal, "runtime", "prover", 1000)
    bad_node_req = make_req(
        pilot_runtimes={"vasp-a": OperatorRuntime(verifier=SimpleNamespace(node=Path("relative/node")), prover=None)}
    )
    with pytest.raises(ValueError, match="verifier runtime"):
        readiness_route.check_target(bad_node_req, principal, "runtime", "default", 1000)

    # KMS target mismatch & corrupt unwrap round-trip
    with pytest.raises(ValueError, match="mismatch"):
        readiness_route.check_target(req_full, principal, "kms", "wrong-provider", 1000)
    bad_kms = MagicMock(spec=readiness_route.KeyProvider)
    bad_kms.provider_id = "bad"
    bad_kms.wrap_dek.return_value = MagicMock()
    bad_kms.unwrap_dek.return_value = b"\x00" * 32
    with pytest.raises(ValueError, match="round-trip"):
        readiness_route.check_target(make_req(key_provider=bad_kms), principal, "kms", "active", 1000)
    assert cipher is not None


async def test_main_lifespan_rejects_invalid_quorum_and_evidence_recipient_env(monkeypatch):
    from src.api.main import create_app, lifespan

    monkeypatch.setenv("PII_MASTER_KEY", "ab" * 32)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.setenv("PILOT_ROOT_QUORUM_POLICIES", "{bad")
    with pytest.raises(RuntimeError, match="Invalid root quorum policy configuration"):
        async with lifespan(create_app()):
            pass  # pragma: no cover

    monkeypatch.delenv("PILOT_ROOT_QUORUM_POLICIES", raising=False)
    monkeypatch.setenv("PILOT_EVIDENCE_RECIPIENTS", "{bad")
    with pytest.raises(RuntimeError, match="Invalid evidence recipient configuration"):
        async with lifespan(create_app()):
            pass  # pragma: no cover
