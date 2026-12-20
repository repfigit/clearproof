"""Unit and empirical tests for Track F peer-audit remediations (W3-#5..W3-#14, W1-#12)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import socket
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from fastapi import FastAPI, HTTPException, Request
from httpx import ASGITransport, AsyncClient

from src.api import main as api_main
from src.api.config import AuthConfig
from src.api.middleware.rate_limit import RateLimiter, trusted_client_ip
from src.api.routes import readiness as readiness_route
from src.api.runtime_bootstrap import load_declarative_bilateral_receivers
from src.auth.principal import Principal
from src.prover.pilot_native_prover import PilotNativeProver
from src.prover.pilot_prover import PilotProver
from src.prover.proof_job_worker import serve
from src.registry.pilot_sanctions import PilotSanctionsTree
from src.services.bilateral_transport import BilateralReceiverConfig
from src.services.proof_jobs import ProofJobService, RetainedProvingInput
from src.services.transfer_session import TransferSessionService
from src.services.trust_profile import OperatorRuntime
from src.storage.key_provider import (
    KeyProvider,
    KeyProviderUnavailableError,
    LocalKeyringProvider,
    VaultTransitKeyProvider,
    kms_request_deadline,
)
from src.storage.keyring import KeyRing, KeyVersion
from src.storage.pilot_cipher import RecordCipher
from src.storage.proof_jobs import JobSnapshot

ROOT = Path(__file__).resolve().parents[2]


def _es256_pem() -> str:
    return (
        ec.generate_private_key(ec.SECP256R1())
        .public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )


def _proving_principal(tenant_id: str = "vasp-a") -> Principal:
    return Principal(
        tenant_id=tenant_id,
        actor_id="prover-bot",
        roles=("proof:generate", "policy:read", "evidence:decrypt"),
        issuer_dids=("did:web:issuer.example",),
    )


def _usage_principal(tenant_id: str = "vasp-a") -> Principal:
    return Principal(
        tenant_id=tenant_id,
        actor_id="ops-reader",
        roles=("usage:read",),
        issuer_dids=(),
    )


# ---------------------------------------------------------------------------
# W3-#5: Worker rolling-update claim compatibility & provable runtime filter
# ---------------------------------------------------------------------------


async def test_w3_5_can_claim_skips_mismatched_targets_and_propagates_kms_outage():
    ring = KeyRing(KeyVersion("v1", bytes.fromhex("11" * 32), 0))
    cipher = RecordCipher(ring)
    principal = _proving_principal()

    valid_req = RetainedProvingInput(
        target_id="target-v1",
        credential_id="cred-1",
        holder_secret="42",
        configuration_digest="a" * 64,
    ).model_dump(mode="json")
    snap_ok = JobSnapshot("1" * 64, "queued", 0, 100, 400, None, principal, valid_req, None)
    snap_bad_req = JobSnapshot("2" * 64, "queued", 0, 100, 400, None, principal, {"bad": True}, None)

    fake_target = MagicMock()
    fake_target.digest = "a" * 64
    fake_target.configuration.context.tenant_id = "vasp-a"

    svc = ProofJobService(MagicMock(), cipher, {("vasp-a", "target-v1"): fake_target})
    # Patch isinstance check for ProvingTarget by using resolve_target directly
    with patch.object(svc, "target", return_value=fake_target):
        assert await svc.can_claim(snap_ok) is True

    # Malformed stored inputs are NOT silently skipped (claimed and rejected as current_state_rejected)
    assert await svc.can_claim(snap_bad_req) is True

    # Missing target -> False (skip without burning an attempt)
    svc_empty = ProofJobService(MagicMock(), cipher, {})
    assert await svc_empty.can_claim(snap_ok) is False

    # Transient KMS unavailability during dynamic target resolution must propagate (not return False)
    runtime = OperatorRuntime(verifier=MagicMock(), prover=MagicMock(), sanctions=PilotSanctionsTree([]))
    svc_dyn = ProofJobService(MagicMock(), cipher, {}, runtimes={"vasp-a": runtime})
    with patch.object(
        TransferSessionService,
        "resolve_proving_target",
        new=AsyncMock(side_effect=KeyProviderUnavailableError("vault down")),
    ):
        with pytest.raises(KeyProviderUnavailableError):
            await svc_dyn.can_claim(snap_ok)

    # ProofJobWorker.run_once() passes can_claim, carries rolling _claim_cursor across polls, and resets when exhausted.
    from src.prover.proof_job_worker import ProofJobWorker

    seen_cursors: list[tuple[int, int, str] | None] = []

    class _RollingQueue:
        async def claim(self, *, can_claim=None, after_cursor=None, cursor_out=None):
            assert can_claim == svc_empty.can_claim
            seen_cursors.append(after_cursor)
            if after_cursor is None and cursor_out is not None:
                cursor_out.append((100, 100, "a" * 64))
            return None

    svc_empty.queue = _RollingQueue()
    worker = ProofJobWorker(svc_empty)
    assert await worker.run_once() is False
    assert worker._claim_cursor == (100, 100, "a" * 64)
    assert await worker.run_once() is False
    assert worker._claim_cursor is None
    assert seen_cursors == [None, (100, 100, "a" * 64)]

    # If claim() times out after recording partial scan progress, run_once() preserves _claim_cursor.
    class _TimeoutQueue:
        async def claim(self, *, can_claim=None, after_cursor=None, cursor_out=None):
            if after_cursor is None and cursor_out is not None:
                cursor_out.append((200, 200, "b" * 64))
            raise TimeoutError("claim budget exceeded")

    worker.queue = _TimeoutQueue()
    with pytest.raises(TimeoutError):
        await worker.run_once()
    assert worker._claim_cursor == (200, 200, "b" * 64)
    with pytest.raises(TimeoutError):
        await worker.run_once()
    assert worker._claim_cursor == (200, 200, "b" * 64)


async def test_w3_5_worker_serve_rejects_verifier_only_runtimes():
    fake_db = MagicMock()
    fake_db.connect = AsyncMock()
    fake_db.close = AsyncMock()
    ring = KeyRing(KeyVersion("v1", bytes.fromhex("22" * 32), 0))
    verifier_only = OperatorRuntime(verifier=MagicMock(), prover=None, sanctions=None)
    missing_sanctions = OperatorRuntime(verifier=MagicMock(), prover=MagicMock(), sanctions=None)

    with (
        patch("src.storage.keyring.load_keyring", return_value=ring),
        patch("src.storage.key_provider.load_key_provider_from_env", return_value=None),
        patch(
            "src.api.runtime_bootstrap.load_declarative_runtimes",
            return_value={"t1": verifier_only, "t2": missing_sanctions},
        ),
        patch("src.storage.database.Database", return_value=fake_db),
        patch("src.services.proving_configuration.load_proving_targets", new=AsyncMock(return_value={})),
        patch("src.api.target_configuration.load_operator_runtimes", new=AsyncMock(return_value={})),
    ):
        with pytest.raises(RuntimeError, match="provable runtimes"):
            await serve()
    fake_db.close.assert_awaited_once()


# ---------------------------------------------------------------------------
# W3-#6: Uvicorn --no-proxy-headers parity & startup proxy-list validation
# ---------------------------------------------------------------------------


def test_w3_6_uvicorn_configs_disable_proxy_headers():
    dockerfile = (ROOT / "docker/api/Dockerfile").read_text("utf-8")
    makefile = (ROOT / "Makefile").read_text("utf-8")
    env_example = (ROOT / ".env.example").read_text("utf-8")
    bench_doc = (ROOT / "docs/benchmarks/2026-10-05-pilot-pairing.md").read_text("utf-8")
    specs_doc = (ROOT / "specs/specs.md").read_text("utf-8")
    assert '"--no-proxy-headers"' in dockerfile
    assert "--no-proxy-headers" in makefile
    assert "--no-proxy-headers" in env_example
    assert "--no-proxy-headers" in bench_doc
    assert '"--no-proxy-headers"' in specs_doc


async def test_w3_6_empirical_uvicorn_no_proxy_headers_ignores_loopback_xff(monkeypatch):
    import uvicorn

    monkeypatch.delenv("RATE_LIMIT_TRUSTED_PROXIES", raising=False)
    app = FastAPI()

    @app.get("/whoami")
    async def whoami(request: Request):
        return {"peer": request.client.host if request.client else None, "trusted_ip": trusted_client_ip(request)}

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        proxy_headers=False,
        lifespan="off",
        access_log=False,
        log_level="error",
    )
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve())
    try:
        for _ in range(50):
            if server.started:
                break
            await asyncio.sleep(0.02)
        async with httpx.AsyncClient() as client:
            resp = await client.get(
                f"http://127.0.0.1:{port}/whoami",
                headers={"X-Forwarded-For": "203.0.113.99"},
            )
        assert resp.status_code == 200
        assert resp.json() == {"peer": "127.0.0.1", "trusted_ip": "127.0.0.1"}
    finally:
        server.should_exit = True
        await task


async def test_w3_6_lifespan_rejects_invalid_rate_limit_trusted_proxies(monkeypatch):
    monkeypatch.setenv("PII_MASTER_KEY", "a" * 64)
    monkeypatch.setenv("AUTH_MODE", "api-key")
    monkeypatch.setenv("API_KEY", "synthetic-key")
    monkeypatch.setenv("RATE_LIMIT_TRUSTED_PROXIES", "not-a-cidr")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    with pytest.raises(RuntimeError, match="Invalid RATE_LIMIT_TRUSTED_PROXIES configuration"):
        async with api_main.lifespan(api_main.create_app()):
            pytest.fail("invalid trusted proxies reached serving state")


# ---------------------------------------------------------------------------
# W3-#9 & W3-#10: Scoped readiness (runtime/prover, bilateral/receiver) +
# non-blocking bounded Vault probe without duplicate KMS round trip
# ---------------------------------------------------------------------------


def test_w3_9_runtime_prover_and_bilateral_receiver_readiness_checks(tmp_path):
    from tests.unit.test_cycle2_sprint1 import _make_bilateral_bundle

    b = _make_bilateral_bundle()
    t_id = b["transfer"].tenant_id
    principal_a = _usage_principal(t_id)
    principal_b = _usage_principal("vasp-b")

    wasm = tmp_path / "pilot_compliance.wasm"
    zkey = tmp_path / "pilot_compliance.zkey"
    wasm.write_bytes(b"wasm")
    zkey.write_bytes(b"zkey")
    manifest = SimpleNamespace(
        wasm=SimpleNamespace(filename=wasm.name, size=4, sha256=hashlib.sha256(b"wasm").hexdigest()),
        proving_key=SimpleNamespace(filename=zkey.name, size=4, sha256=hashlib.sha256(b"zkey").hexdigest()),
    )
    verifier = SimpleNamespace(node=Path(sys.executable), artifacts=SimpleNamespace(manifest=manifest))
    js_prover = MagicMock(spec=PilotProver)
    js_prover.root = tmp_path
    js_prover.verifier = verifier
    sanctions = PilotSanctionsTree([])

    def req(**state):
        return SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(**state)))

    # Unsupported runtime target_id rejected
    with pytest.raises(ValueError, match="Unsupported runtime"):
        readiness_route.check_target(
            req(pilot_runtimes={t_id: OperatorRuntime(verifier=verifier, prover=js_prover, sanctions=sanctions)}),
            principal_a,
            "runtime",
            "other",
            1000,
        )

    # runtime/prover missing sanctions tree fails closed
    with pytest.raises(ValueError, match="sanctions tree"):
        readiness_route.check_target(
            req(pilot_runtimes={t_id: OperatorRuntime(verifier=verifier, prover=js_prover, sanctions=None)}),
            principal_a,
            "runtime",
            "prover",
            1000,
        )

    # runtime/prover with wrong-sized artifact fails closed
    wasm.write_bytes(b"short")
    with pytest.raises(ValueError, match="proving artifact"):
        readiness_route.check_target(
            req(pilot_runtimes={t_id: OperatorRuntime(verifier=verifier, prover=js_prover, sanctions=sanctions)}),
            principal_a,
            "runtime",
            "prover",
            1000,
        )
    wasm.write_bytes(b"wasm")

    # runtime/prover with same-size corrupted artifact fails closed on SHA-256 mismatch
    wasm.write_bytes(b"XXXX")
    with pytest.raises(ValueError, match="Corrupted proving artifact"):
        readiness_route.check_target(
            req(pilot_runtimes={t_id: OperatorRuntime(verifier=verifier, prover=js_prover, sanctions=sanctions)}),
            principal_a,
            "runtime",
            "prover",
            1000,
        )
    wasm.write_bytes(b"wasm")

    # runtime/prover with native prover missing executable binary fails closed
    native_prover = MagicMock(spec=PilotNativeProver)
    native_prover.javascript = js_prover
    native_prover.verifier = verifier
    native_prover.binary = tmp_path / "nonexistent-rapidsnark"
    native_prover.binary_sha256 = hashlib.sha256(b"good-native").hexdigest()
    with pytest.raises(ValueError, match="native runtime"):
        readiness_route.check_target(
            req(pilot_runtimes={t_id: OperatorRuntime(verifier=verifier, prover=native_prover, sanctions=sanctions)}),
            principal_a,
            "runtime",
            "prover",
            1000,
        )
    # runtime/prover with executable native prover whose SHA-256 changed after load fails closed
    native_bin = tmp_path / "rapidsnark-bin"
    native_bin.write_bytes(b"tampered-binary")
    native_bin.chmod(0o700)
    native_prover.binary = native_bin
    with pytest.raises(ValueError, match="Corrupted native runtime"):
        readiness_route.check_target(
            req(pilot_runtimes={t_id: OperatorRuntime(verifier=verifier, prover=native_prover, sanctions=sanctions)}),
            principal_a,
            "runtime",
            "prover",
            1000,
        )

    # bilateral/receiver checks:
    base_kwargs = dict(
        recipient_did=b["recipient_did"],
        signing_key=b["recipient_sign_key"],
        peer_trust=b["receiver_trust"],
        decision_trust=b["decision_trust"],
        information_trust=b["information_trust"],
        recipient_trust=b["recipient_trust"],
        private_keys={b["recipient_key_id"]: b["recipient_hpke_priv"]},
        source_id="trp-in",
    )

    # 1. Receiver without transfer context fails closed
    no_ctx = BilateralReceiverConfig(**base_kwargs)
    with pytest.raises(ValueError, match="Unavailable bilateral receiver"):
        readiness_route.check_target(
            req(bilateral_receivers={b["recipient_did"]: no_ctx}), principal_a, "bilateral", "receiver", 1000
        )

    # 2. Non-config entry in dict fails closed
    with pytest.raises(ValueError, match="Unavailable bilateral receiver"):
        readiness_route.check_target(
            req(bilateral_receivers={"bad": object()}), principal_a, "bilateral", "receiver", 1000
        )

    # 3. Cross-tenant receiver (transfer belongs to vasp-a) fails for vasp-b, passes for vasp-a
    static_a = BilateralReceiverConfig(**base_kwargs, transfer=b["transfer"], context=b["context"])
    readiness_route.check_target(
        req(bilateral_receivers={b["recipient_did"]: static_a}), principal_a, "bilateral", "receiver", 1000
    )
    with pytest.raises(ValueError, match="Unavailable bilateral receiver"):
        readiness_route.check_target(
            req(bilateral_receivers={b["recipient_did"]: static_a}), principal_b, "bilateral", "receiver", 1000
        )

    # 4. transfers_by_digest scoped by tenant; explicitly empty {} takes precedence over static pair!
    empty_map_with_static = BilateralReceiverConfig(
        **base_kwargs, transfers_by_digest={}, transfer=b["transfer"], context=b["context"]
    )
    with pytest.raises(ValueError, match="Unavailable bilateral receiver"):
        readiness_route.check_target(
            req(bilateral_receivers={b["recipient_did"]: empty_map_with_static}),
            principal_a,
            "bilateral",
            "receiver",
            1000,
        )

    non_callable_resolver = BilateralReceiverConfig(**base_kwargs, transfer_resolver="not-callable", tenant_id=t_id)
    with pytest.raises(ValueError, match="Unavailable bilateral receiver"):
        readiness_route.check_target(
            req(bilateral_receivers={b["recipient_did"]: non_callable_resolver}),
            principal_a,
            "bilateral",
            "receiver",
            1000,
        )

    mapped_a = BilateralReceiverConfig(
        **base_kwargs, transfers_by_digest={b["transfer"].digest: (b["transfer"], b["context"])}
    )
    readiness_route.check_target(
        req(bilateral_receivers={b["recipient_did"]: mapped_a}), principal_a, "bilateral", "receiver", 1000
    )
    with pytest.raises(ValueError, match="Unavailable bilateral receiver"):
        readiness_route.check_target(
            req(bilateral_receivers={b["recipient_did"]: mapped_a}), principal_b, "bilateral", "receiver", 1000
        )

    # 5. transfer_resolver without any tenant binding fails closed
    unbound_resolver = BilateralReceiverConfig(**base_kwargs, transfer_resolver=lambda r: (b["transfer"], b["context"]))
    with pytest.raises(ValueError, match="Unavailable bilateral receiver"):
        readiness_route.check_target(
            req(bilateral_receivers={b["recipient_did"]: unbound_resolver}), principal_a, "bilateral", "receiver", 1000
        )

    # 6. transfer_resolver with explicit tenant_id or events binding passes only for matching tenant
    tenant_bound = BilateralReceiverConfig(
        **base_kwargs, transfer_resolver=lambda r: (b["transfer"], b["context"]), tenant_id=t_id
    )
    readiness_route.check_target(
        req(bilateral_receivers={b["recipient_did"]: tenant_bound}), principal_a, "bilateral", "receiver", 1000
    )
    with pytest.raises(ValueError, match="Unavailable bilateral receiver"):
        readiness_route.check_target(
            req(bilateral_receivers={b["recipient_did"]: tenant_bound}), principal_b, "bilateral", "receiver", 1000
        )

    events_bound = BilateralReceiverConfig(
        **base_kwargs,
        transfer_resolver=lambda r: (b["transfer"], b["context"]),
        events=SimpleNamespace(principal=principal_a),
    )
    readiness_route.check_target(
        req(bilateral_receivers={b["recipient_did"]: events_bound}), principal_a, "bilateral", "receiver", 1000
    )
    with pytest.raises(ValueError, match="Unavailable bilateral receiver"):
        readiness_route.check_target(
            req(bilateral_receivers={b["recipient_did"]: events_bound}), principal_b, "bilateral", "receiver", 1000
        )

    # 7. Declarative bilateral receiver rejects mismatched tenant_id vs transfers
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
            {"transfer": b["transfer"].model_dump(mode="json"), "context": b["context"].model_dump(mode="json")}
        ],
        "use_durable_replay": True,
        "tenant_id": "other-tenant",
    }
    with pytest.raises(ValueError, match="differs from configured tenant_id"):
        load_declarative_bilateral_receivers(
            MagicMock(), {"PILOT_BILATERAL_RECEIVERS": json.dumps({"receivers": [receiver_spec]})}
        )


async def test_w3_10_readiness_runs_vault_off_event_loop_with_bounded_timeout_and_no_duplicate_roundtrip(monkeypatch):
    ring = KeyRing(KeyVersion("v1", bytes.fromhex("33" * 32), 0))
    calls: list[tuple[str, float | None, int]] = []
    fail_mode = {"fail": False, "delay": 0.05}
    main_tid = threading.get_ident()
    stored: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.url.path, request.extensions.get("timeout", {}).get("read"), threading.get_ident()))
        time.sleep(fail_mode["delay"])
        if fail_mode["fail"]:
            return httpx.Response(503, json={"errors": ["sealed"]})
        body = json.loads(request.content.decode("utf-8"))
        if request.url.path.endswith("/encrypt/kek"):
            token = f"vault:v1:{body['plaintext']}"
            stored[token] = body["plaintext"]
            return httpx.Response(200, json={"data": {"ciphertext": token}})
        return httpx.Response(200, json={"data": {"plaintext": stored[body["ciphertext"]]}})

    provider = VaultTransitKeyProvider(
        base_url="https://vault.example",
        token="test-token",
        key_name="kek",
        timeout_seconds=10.0,
        transport=httpx.MockTransport(handler),
    )
    cipher = RecordCipher(ring, key_provider=provider)

    app = FastAPI()
    app.include_router(readiness_route.router)
    app.dependency_overrides[readiness_route.pilot_readiness_limiter] = lambda: None
    app.dependency_overrides[readiness_route.TenantPrincipalDependency] = lambda: _usage_principal("vasp-a")
    app.state.record_cipher = cipher
    app.state.key_provider = provider
    app.state.db = SimpleNamespace(is_ready=True)

    monkeypatch.setattr(readiness_route, "probe_database_readiness", AsyncMock(return_value=(True, True)))

    # 1. Happy path: runs off event loop (concurrent ticks advance!), clamps Vault timeout to <=2s,
    # and executes ONLY 1 encrypt + 1 decrypt (zero duplicate KMS round trip!).
    ticks = 0

    async def ticker():
        nonlocal ticks
        for _ in range(4):
            await asyncio.sleep(0.01)
            ticks += 1

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp, _ = await asyncio.gather(client.get("/pilot/readiness/kms/active"), ticker())
    assert resp.status_code == 200
    assert resp.json()["checks"] == {
        "database": True,
        "migration_history": True,
        "storage_key": True,
        "target_configuration": True,
    }
    assert ticks >= 2
    assert len(calls) == 2
    assert all(tid != main_tid for _, _, tid in calls)
    assert all(timeout is not None and 0 < timeout <= 2.0 for _, timeout, _ in calls)
    assert calls[1][1] < calls[0][1]

    # 2. Failed storage_key probe does NOT hammer Vault a second time for kms readiness.
    calls.clear()
    fail_mode["fail"] = True
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp_fail = await client.get("/pilot/readiness/kms/active")
    assert resp_fail.status_code == 503
    assert resp_fail.json()["checks"]["storage_key"] is False
    assert resp_fail.json()["checks"]["target_configuration"] is False
    assert len(calls) == 1

    # 3. Shared monotonic deadline aborts unwrap_dek immediately if wrap_dek already consumed the budget.
    calls.clear()
    fail_mode["fail"] = False
    fail_mode["delay"] = 0.08
    monkeypatch.setattr(readiness_route, "READINESS_PROBE_TIMEOUT_SECONDS", 0.05)
    started = time.monotonic()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        resp_timeout = await client.get("/pilot/readiness/kms/active")
    elapsed = time.monotonic() - started
    await asyncio.sleep(0.06)
    assert resp_timeout.status_code == 503
    assert resp_timeout.json()["checks"]["storage_key"] is False
    assert resp_timeout.json()["checks"]["target_configuration"] is False
    assert elapsed < 0.35
    assert len(calls) == 1

    # Direct expired deadline guard raises immediately with 0 HTTP calls.
    calls.clear()
    with kms_request_deadline(time.monotonic() - 0.1):
        with pytest.raises(KeyProviderUnavailableError, match="deadline exceeded"):
            provider.wrap_dek(bytes(range(32)), aad=b"probe")
    assert len(calls) == 0

    # _run_bounded_probe holds its semaphore permit until the underlying worker thread actually exits.
    gate = threading.Event()
    started_thread = threading.Event()
    sem = asyncio.Semaphore(1)

    def _blocking_probe():
        started_thread.set()
        gate.wait(timeout=2.0)
        raise RuntimeError("background failure after timeout")

    with pytest.raises(TimeoutError):
        await readiness_route._run_bounded_probe(sem, 0.04, _blocking_probe)
    assert started_thread.is_set()
    assert sem.locked()
    with pytest.raises(TimeoutError):
        await readiness_route._run_bounded_probe(sem, 0.03, lambda: True)
    gate.set()
    for _ in range(50):
        if not sem.locked():
            break
        await asyncio.sleep(0.01)
    assert not sem.locked()
    assert await readiness_route._run_bounded_probe(sem, 0.5, lambda: "ok") == "ok"
    with pytest.raises(TimeoutError):
        await readiness_route._run_bounded_probe(sem, 0.0, lambda: "never")
    assert not sem.locked()
    assert isinstance(LocalKeyringProvider(ring), KeyProvider)


# ---------------------------------------------------------------------------
# W3-#11: sanctions-update.yml pins base SHA and artifact digests across jobs
# ---------------------------------------------------------------------------


def test_w3_11_sanctions_update_workflow_pins_base_sha_and_artifact_digests():
    wf = yaml.safe_load((ROOT / ".github/workflows/sanctions-update.yml").read_text("utf-8"))
    update_job = wf["jobs"]["update-sanctions-tree"]
    publish_job = wf["jobs"]["publish-sanctions-pr"]

    feed_step = next(s for s in update_job["steps"] if s.get("name") == "Build normalized sanctions address list")
    assert feed_step["env"]["EU_SANCTIONS_URL"] == "${{ secrets.EU_SANCTIONS_URL }}"
    assert str(wf).count("secrets.EU_SANCTIONS_URL") == 1

    assert "base_sha" in update_job["outputs"]
    assert "sanctions_sha256" in update_job["outputs"]
    assert "pilot_sanctions_sha256" in update_job["outputs"]

    publish_step = next(s for s in publish_job["steps"] if s.get("name") == "Create branch and open PR")
    env = publish_step["env"]
    script = publish_step["run"]
    assert env["BASE_SHA"] == "${{ needs.update-sanctions-tree.outputs.base_sha }}"
    assert env["SANCTIONS_SHA256"] == "${{ needs.update-sanctions-tree.outputs.sanctions_sha256 }}"
    assert env["PILOT_SANCTIONS_SHA256"] == "${{ needs.update-sanctions-tree.outputs.pilot_sanctions_sha256 }}"
    assert "CURRENT_MAIN_SHA=$(git rev-parse HEAD)" in script
    assert 'if [ "$CURRENT_MAIN_SHA" != "$BASE_SHA" ]' in script
    assert "sha256sum --check --status" in script
    assert 'git checkout -B "$BRANCH_NAME" "$BASE_SHA"' in script
    assert "Sanctions-Base-SHA: $BASE_SHA" in script
    assert "REMOTE_MAIN_SHA=$(git ls-remote origin refs/heads/main" in script
    assert "POST_PUSH_MAIN_SHA=$(git ls-remote origin refs/heads/main" in script
    assert "--base main" in script

    ci_wf = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text("utf-8"))
    triggers = ci_wf.get("on", ci_wf.get(True))
    assert "merge_group" in triggers
    freshness_step = next(
        s
        for s in ci_wf["jobs"]["lint"]["steps"]
        if s.get("name") == "Enforce sanctions PR base freshness against current main"
    )
    assert "sanctions-update/pending" in freshness_step["if"]
    assert "merge_group" in freshness_step["if"]
    assert "--unshallow" in freshness_step["run"]
    assert "CHANGED_SANCTIONS" in freshness_step["run"]
    assert "%(trailers:key=Sanctions-Base-SHA,unfold)" in freshness_step["run"]
    assert "valueonly" not in freshness_step["run"]
    assert 'for sha in "${TRAILERS[@]}"; do' in freshness_step["run"]
    assert "Sanctions-Base-SHA" in freshness_step["run"]
    assert 'sanctions_tree_diff.py --ref "$TARGET_MAIN_SHA"' in freshness_step["run"]
    branch_doc = (ROOT / ".github/BRANCH_PROTECTION.md").read_text("utf-8")
    assert "strict: true" in branch_doc and "merge_group" in branch_doc


# ---------------------------------------------------------------------------
# W3-#13: Startup validation for AUTH_MODE, JWT keys, and api-key without DB
# ---------------------------------------------------------------------------


def test_w3_13_auth_config_validate_for_startup():
    p256 = _es256_pem()
    p384 = (
        ec.generate_private_key(ec.SECP384R1())
        .public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )
    ed_pub = (
        ed25519.Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )

    # Unsupported mode fails
    with pytest.raises(ValueError, match="Unsupported AUTH_MODE"):
        AuthConfig(auth_mode="jtw").validate_for_startup()

    # JWT mode without keys fails
    with pytest.raises(ValueError, match="requires JWT_PUBLIC_KEY or JWT_PUBLIC_KEYS"):
        AuthConfig(auth_mode="jwt").validate_for_startup()

    # JWT mode with invalid PEM or wrong curve fails
    with pytest.raises(ValueError, match="valid PEM"):
        AuthConfig(auth_mode="jwt", jwt_public_key="not-a-pem").validate_for_startup()
    with pytest.raises(ValueError, match="ES256"):
        AuthConfig(auth_mode="jwt", jwt_public_key=p384).validate_for_startup()
    with pytest.raises(ValueError, match="ES256"):
        AuthConfig(auth_mode="jwt", jwt_public_keys=(("k1", ed_pub),)).validate_for_startup()

    # JWT mode with valid single or multi P-256 keys passes
    AuthConfig(auth_mode="jwt", jwt_public_key=p256).validate_for_startup()
    AuthConfig(auth_mode="jwt", jwt_public_keys=(("k1", p256),)).validate_for_startup()

    # api-key mode without API_KEY fails when no DB, passes when DB is configured (tenant API keys)
    with pytest.raises(ValueError, match="requires API_KEY"):
        AuthConfig(auth_mode="api-key", api_key="").validate_for_startup(has_database=False)
    AuthConfig(auth_mode="api-key", api_key="").validate_for_startup(has_database=True)
    AuthConfig(auth_mode="api-key", api_key="secret").validate_for_startup(has_database=False)

    # siwe mode passes
    AuthConfig(auth_mode="siwe").validate_for_startup()

    # Padded AUTH_MODE is normalized identically by from_env(), validate_for_startup(), and JWTAuthDependency
    padded = AuthConfig.from_env({"AUTH_MODE": " API-KEY ", "API_KEY": "secret"})
    assert padded.auth_mode == "api-key"
    padded.validate_for_startup()


async def test_w3_13_padded_auth_mode_works_consistently_at_startup_and_request(monkeypatch):
    from fastapi import Depends

    from src.api.middleware.auth import JWTAuthDependency

    monkeypatch.setenv("PII_MASTER_KEY", "a" * 64)
    monkeypatch.setenv("AUTH_MODE", " api-key ")
    monkeypatch.setenv("API_KEY", "padded-key")
    monkeypatch.delenv("DATABASE_URL", raising=False)
    app = api_main.create_app()

    @app.get("/_padded_auth_probe")
    async def probe(claims: dict = Depends(JWTAuthDependency)):
        return claims

    async with api_main.lifespan(app):
        assert app.state.auth_config.auth_mode == "api-key"
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://local") as client:
            ok = await client.get("/_padded_auth_probe", headers={"X-API-Key": "padded-key"})
            assert ok.status_code == 200


async def test_w3_13_lifespan_rejects_bad_auth_mode_or_missing_jwt_key(monkeypatch):
    monkeypatch.setenv("PII_MASTER_KEY", "a" * 64)
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("JWT_PUBLIC_KEY", raising=False)
    monkeypatch.delenv("JWT_PUBLIC_KEYS", raising=False)

    monkeypatch.setenv("AUTH_MODE", "typo-mode")
    with pytest.raises(RuntimeError, match="Invalid authentication configuration"):
        async with api_main.lifespan(api_main.create_app()):
            pytest.fail("bad AUTH_MODE reached serving state")

    monkeypatch.setenv("AUTH_MODE", "jwt")
    with pytest.raises(RuntimeError, match="Invalid authentication configuration"):
        async with api_main.lifespan(api_main.create_app()):
            pytest.fail("missing JWT_PUBLIC_KEY reached serving state")


# ---------------------------------------------------------------------------
# W3-#14: Dynamic proving target resolution does NOT require proof:inspect
# ---------------------------------------------------------------------------


async def test_w3_14_resolve_proving_target_uses_proving_roles_without_proof_inspect():
    ring = KeyRing(KeyVersion("v1", bytes.fromhex("44" * 32), 0))
    cipher = RecordCipher(ring)
    principal = _proving_principal()
    assert "proof:inspect" not in principal.roles

    svc = TransferSessionService(MagicMock(), cipher, principal)
    # Public read() and resolve_statement() STILL require proof:inspect
    with pytest.raises(HTTPException) as exc:
        await svc.read("sess-1")
    assert exc.value.status_code == 403

    with pytest.raises(HTTPException) as exc2:
        await svc.resolve_statement("sess-1")
    assert exc2.value.status_code == 403

    # resolve_proving_target() checks proof:generate, policy:read, evidence:decrypt (NOT proof:inspect)
    # and reaches storage read cleanly without 403.
    with patch.object(svc._store, "read", new=AsyncMock(return_value=None)):
        from src.services.transfer_session import TransferSessionNotFound

        with pytest.raises(TransferSessionNotFound):
            await svc.resolve_proving_target("sess-1", MagicMock(spec=OperatorRuntime))


# ---------------------------------------------------------------------------
# W1-#12: In-memory rate limiter sheds overflow and prunes expired self-bucket
# ---------------------------------------------------------------------------


async def test_w1_12_in_memory_expired_self_entry_cannot_bypass_max_clients_when_full(monkeypatch):
    from src.api.middleware import rate_limit

    clock = SimpleNamespace(now=100.0)
    monkeypatch.setattr(rate_limit.time, "monotonic", lambda: clock.now)
    limiter = RateLimiter(max_requests=2, window_seconds=10, max_clients=2)

    req_a = SimpleNamespace(
        headers={}, client=SimpleNamespace(host="198.51.100.1"), app=SimpleNamespace(state=SimpleNamespace())
    )
    req_b = SimpleNamespace(
        headers={}, client=SimpleNamespace(host="198.51.100.2"), app=SimpleNamespace(state=SimpleNamespace())
    )
    req_c = SimpleNamespace(
        headers={}, client=SimpleNamespace(host="198.51.100.3"), app=SimpleNamespace(state=SimpleNamespace())
    )

    await limiter(req_a)  # t=100
    clock.now = 105.0
    await limiter(req_b)  # t=105
    # Advance to t=111 so .1 is expired while .2 is still active; avoid periodic sweep.
    clock.now = 111.0
    limiter._last_sweep = clock.now
    await limiter(req_c)  # prunes expired .1, admits .3 -> active = {.2, .3}
    assert set(limiter._requests) == {"ip:198.51.100.2", "ip:198.51.100.3"}

    # Lower max_clients dynamically to 1 while .2 is expired and .3 is active:
    # .2 returning after expiry drops its empty deque and is shed because active {.3} already fills max_clients=1.
    limiter.max_clients = 1
    clock.now = 116.0
    limiter._last_sweep = clock.now
    with pytest.raises(HTTPException) as err:
        await limiter(req_b)
    assert err.value.status_code == 429
    assert set(limiter._requests) == {"ip:198.51.100.3"}


def test_w3_12_run_pilot_refuses_missing_circom_or_node(tmp_path):
    import shutil
    import subprocess

    if os.geteuid() == 0:
        pytest.skip("refuses root")
    bins = tmp_path / "bin"
    bins.mkdir()
    for name in ("id", "date", "mv", "mkdir", "rm", "echo", "bash"):
        (bins / name).symlink_to(shutil.which(name))
    data = tmp_path / "data"
    data.mkdir()
    ptau = data / "ppot_0080_17.ptau"
    ptau.write_text("x")
    # Read the checksum line like sha256sum --check, so pipefail cannot see a premature close.
    (bins / "sha256sum").write_text("#!/bin/bash\nread -r digest path\n")
    (bins / "sha256sum").chmod(0o755)
    res = subprocess.run(
        ["/bin/bash", str(ROOT / "docker/pilot/run-pilot.sh")],
        cwd=tmp_path,
        env={"PATH": str(bins), "PILOT_DATA": str(data)},
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert res.returncode == 1
    assert "circom and node must be on PATH" in res.stderr
