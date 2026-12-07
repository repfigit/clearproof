# SPDX-License-Identifier: Apache-2.0
"""Bounded, tenant-scoped configuration preflight; no proof or authorization."""

import asyncio
import hashlib
import hmac
import os
import stat
import time
import weakref
from contextlib import suppress
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response

from src.api.config import require_record_cipher
from src.api.middleware.principal import TenantPrincipalDependency
from src.api.middleware.rate_limit import pilot_readiness_limiter
from src.api.routes.custody import CustodyIntegrationRuntime
from src.auth.principal import Principal
from src.protocol.root_quorum import RootQuorumPolicy
from src.protocol.transfer import Epoch, OpaqueId, Record, VerificationContext
from src.prover.pilot_native_prover import MAX_BINARY, MAX_KEY, PilotNativeProver
from src.prover.pilot_prover import PilotProver
from src.prover.pilot_roots import verify_pilot_roots
from src.prover.pilot_verifier import PilotPairingVerifier
from src.registry.pilot_sanctions import PilotSanctionsTree
from src.services.bilateral_transport import BilateralReceiverConfig, BilateralSenderConfig
from src.services.proof_inspection import CurrentStatementConfiguration
from src.services.targets import InspectionTarget, ProvingTarget
from src.services.trust_profile import OperatorRuntime
from src.storage.database import SCHEMA_VERSION, probe_database_readiness
from src.storage.key_provider import KeyProvider, kms_request_deadline

READINESS_PROBE_TIMEOUT_SECONDS = 2.0
READINESS_MAX_CONCURRENT_PROBES = 4
_PROBE_SEMAPHORES: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore] = weakref.WeakKeyDictionary()


def _readiness_probe_semaphore() -> asyncio.Semaphore:
    loop = asyncio.get_running_loop()
    sem = _PROBE_SEMAPHORES.get(loop)
    if sem is None:
        sem = asyncio.Semaphore(READINESS_MAX_CONCURRENT_PROBES)
        _PROBE_SEMAPHORES[loop] = sem
    return sem


router = APIRouter(
    prefix="/pilot/readiness",
    tags=["pilot-readiness"],
    dependencies=[Depends(pilot_readiness_limiter)],
)
Capability = Literal["inspection", "proving", "runtime", "kms", "bilateral", "custody", "quorum"]


class ReadinessChecks(Record):
    database: bool
    migration_history: bool
    storage_key: bool
    target_configuration: bool


class ReadinessReport(Record):
    schema_version: Literal["clearproof-pilot-readiness-v1"] = "clearproof-pilot-readiness-v1"
    scope: Literal["configured-target-preflight"] = "configured-target-preflight"
    status: Literal["ready", "not_ready"]
    capability: Capability
    checked_at: Epoch
    checks: ReadinessChecks
    current_state_checked: Literal[False] = False
    authorization_consumed: Literal[False] = False
    production_eligible: Literal[False] = False


def _check_pinned_regular_file(
    path: Path,
    expected_sha256: str,
    *,
    expected_size: int | None = None,
    max_size: int | None = None,
    executable: bool = False,
    label: str,
) -> None:
    """Validate a pinned regular file using O_NOFOLLOW + fstat + SHA-256 (matching PilotNativeProver)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        raise ValueError(f"Unavailable {label}") from None
    try:
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode):
            raise ValueError(f"Unavailable {label}")
        if expected_size is not None and meta.st_size != expected_size:
            raise ValueError(f"Unavailable {label}")
        if max_size is not None and not 0 < meta.st_size <= max_size:
            raise ValueError(f"Unavailable {label}")
        if executable and (
            not meta.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH) or not os.access(path, os.X_OK)
        ):
            raise ValueError(f"Unavailable {label}")
        digest = hashlib.sha256()
        with os.fdopen(fd, "rb", closefd=False) as stream:
            for chunk in iter(lambda: stream.read(262144), b""):
                digest.update(chunk)
        if not hmac.compare_digest(digest.hexdigest(), expected_sha256):
            raise ValueError(f"Corrupted {label}")
    finally:
        os.close(fd)


def _check_prover_runtime(prover) -> None:
    if not isinstance(prover, (PilotProver, PilotNativeProver)):
        raise ValueError("Unavailable prover configuration")
    is_native = isinstance(prover, PilotNativeProver)
    javascript = prover.javascript if is_native else prover
    manifest = prover.verifier.artifacts.manifest
    for role in ("wasm", "proving_key"):
        artifact = getattr(manifest, role)
        _check_pinned_regular_file(
            javascript.root / artifact.filename,
            artifact.sha256,
            expected_size=artifact.size,
            max_size=MAX_KEY if is_native else None,
            label="proving artifact",
        )
    if is_native:
        if not prover.binary.is_absolute():
            raise ValueError("Unavailable native runtime")
        _check_pinned_regular_file(
            prover.binary,
            prover.binary_sha256,
            max_size=MAX_BINARY,
            executable=True,
            label="native runtime",
        )


def _receiver_ready_for_tenant(cfg: object, tenant_id: str) -> bool:
    if not isinstance(cfg, BilateralReceiverConfig):
        return False
    # Mirror BilateralReceiverService._resolve_transfer_and_context precedence:
    # transfer_resolver > transfers_by_digest (even if empty) > (transfer, context).
    bound_tenants: set[str] = set()
    if cfg.tenant_id is not None:
        if cfg.tenant_id != tenant_id:
            return False
        bound_tenants.add(cfg.tenant_id)
    if cfg.events is not None:
        if cfg.events.principal.tenant_id != tenant_id:
            return False
        bound_tenants.add(cfg.events.principal.tenant_id)
    if cfg.transfer_resolver is not None:
        if not callable(cfg.transfer_resolver):
            return False
    elif cfg.transfers_by_digest is not None:
        if not cfg.transfers_by_digest:
            return False
        if tenant_id not in {transfer.tenant_id for transfer, _ in cfg.transfers_by_digest.values()}:
            return False
        bound_tenants.add(tenant_id)
    elif cfg.transfer is not None and cfg.context is not None:
        if cfg.transfer.tenant_id != tenant_id:
            return False
        bound_tenants.add(cfg.transfer.tenant_id)
    else:
        return False
    return tenant_id in bound_tenants


def _probe_storage_key(cipher, tenant_id: str) -> bool:
    value = {"probe": "synthetic-readiness-v1"}
    row = {**cipher.seal(tenant_id, "readiness", "synthetic-probe", 1, value), "revision": 1}
    return cipher.open(tenant_id, "readiness", "synthetic-probe", row) == value


async def _run_bounded_probe(sem: asyncio.Semaphore, timeout_seconds: float, fn, *args):
    """Run ``fn(*args)`` off the event loop while holding ``sem`` until the thread finishes."""
    deadline = time.monotonic() + timeout_seconds
    async with asyncio.timeout(timeout_seconds):
        await sem.acquire()
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        sem.release()
        raise TimeoutError("Readiness probe deadline exceeded")

    def _run():
        with kms_request_deadline(deadline):
            return fn(*args)

    task = asyncio.create_task(asyncio.to_thread(_run))

    def _release(done_task: asyncio.Task) -> None:
        with suppress(asyncio.CancelledError):
            done_task.exception()
        sem.release()

    task.add_done_callback(_release)
    async with asyncio.timeout(remaining):
        return await asyncio.shield(task)


def _check_extended_capability(
    request: Request,
    principal: Principal,
    capability: Capability,
    target_id: str,
    *,
    tested_key_provider: KeyProvider | None = None,
    storage_key_ok: bool = False,
) -> None:
    if capability == "runtime":
        if target_id not in ("default", "prover"):
            raise ValueError("Unsupported runtime readiness target")
        runtimes = getattr(request.app.state, "pilot_runtimes", None)
        runtime = runtimes.get(principal.tenant_id) if isinstance(runtimes, dict) else None
        if not isinstance(runtime, OperatorRuntime):
            raise ValueError("Unavailable declarative runtime")
        node = runtime.verifier.node
        if not node.is_absolute() or not node.is_file() or not os.access(node, os.X_OK):
            raise ValueError("Unavailable verifier runtime")
        if target_id == "prover":
            _check_prover_runtime(runtime.prover)
            if not isinstance(runtime.sanctions, PilotSanctionsTree):
                raise ValueError("Unavailable runtime sanctions tree")
        return
    if capability == "kms":
        provider = getattr(request.app.state, "key_provider", None)
        if not isinstance(provider, KeyProvider):
            raise ValueError("Unavailable KMS provider")
        if target_id != "active" and target_id != provider.provider_id:
            raise ValueError("KMS provider target mismatch")
        if tested_key_provider is provider:
            if not storage_key_ok:
                raise ValueError("KMS probe round-trip failed")
            return
        probe_dek = bytes(range(32))
        aad = f"readiness:{principal.tenant_id}".encode("utf-8")
        if provider.unwrap_dek(provider.wrap_dek(probe_dek, aad=aad), aad=aad) != probe_dek:
            raise ValueError("KMS probe round-trip failed")
        return
    if capability == "bilateral":
        senders = getattr(request.app.state, "bilateral_senders", None)
        receivers = getattr(request.app.state, "bilateral_receivers", None)
        if target_id == "sender":
            if not isinstance(senders, dict) or not isinstance(senders.get(principal.tenant_id), BilateralSenderConfig):
                raise ValueError("Unavailable bilateral sender")
            return
        if target_id == "receiver":
            if not isinstance(receivers, dict) or not any(
                _receiver_ready_for_tenant(cfg, principal.tenant_id) for cfg in receivers.values()
            ):
                raise ValueError("Unavailable bilateral receiver")
            return
        raise ValueError("Unsupported bilateral readiness target")
    if capability == "custody":
        integrations = getattr(request.app.state, "custody_integrations", None)
        if not isinstance(integrations, dict) or not isinstance(
            integrations.get((principal.tenant_id, target_id)), CustodyIntegrationRuntime
        ):
            raise ValueError("Unavailable custody integration")
        return
    policies = getattr(request.app.state, "root_quorum_policies", None)
    if not isinstance(policies, dict) or not isinstance(
        policies.get((principal.tenant_id, target_id)), RootQuorumPolicy
    ):
        raise ValueError("Unavailable root quorum policy")


def check_target(
    request: Request,
    principal: Principal,
    capability: Capability,
    target_id: str,
    now: int,
    *,
    tested_key_provider: KeyProvider | None = None,
    storage_key_ok: bool = False,
) -> None:
    """Check operator-selected loaded inputs, never caller-supplied trust."""
    if capability not in ("inspection", "proving"):
        _check_extended_capability(
            request,
            principal,
            capability,
            target_id,
            tested_key_provider=tested_key_provider,
            storage_key_ok=storage_key_ok,
        )
        return
    attribute = "pilot_inspection_targets" if capability == "inspection" else "pilot_proving_targets"
    targets = getattr(request.app.state, attribute, None)
    if type(targets) is not dict or len(targets) > 256:
        raise ValueError("Unavailable target configuration")
    target = targets.get((principal.tenant_id, target_id))
    expected = InspectionTarget if capability == "inspection" else ProvingTarget
    if not isinstance(target, expected) or not isinstance(target.configuration, CurrentStatementConfiguration):
        raise ValueError("Unavailable target configuration")
    config = target.configuration
    if (config.context.tenant_id, config.transfer.tenant_id, config.root_pins.tenant_id) != (principal.tenant_id,) * 3:
        raise ValueError("Unavailable target configuration")
    verifier = target.verifier if capability == "inspection" else target.prover.verifier
    if not isinstance(verifier, PilotPairingVerifier):
        raise ValueError("Unavailable verifier configuration")
    verifier.artifacts.check_artifact_context(config.context)
    if not verifier.node.is_absolute() or not verifier.node.is_file() or not os.access(verifier.node, os.X_OK):
        raise ValueError("Unavailable verifier runtime")
    VerificationContext.model_validate({**config.context.model_dump(), "evaluated_at": now}).check_transfer(
        config.transfer
    )
    config.policy_trust.for_transfer(config.transfer, config.context, tenant_id=principal.tenant_id, now=now)
    for at in (config.context.evaluated_at, now):
        config.valuation_trust.verify_for_transfer(
            config.valuation_approval, config.transfer, config.registry, tenant_id=principal.tenant_id, now=at
        )
    verify_pilot_roots(
        trust=config.root_trust,
        pins=config.root_pins,
        context=config.context,
        issuance=config.issuance,
        issuers=config.issuers,
        sanctions=config.sanctions,
        now=now,
    )
    if capability == "proving":
        if target.sanctions.root != config.sanctions.snapshot.root:
            raise ValueError("Unavailable target configuration")
        _check_prover_runtime(target.prover)


@router.get(
    "/{capability}/{target_id}",
    summary="Check scoped target configuration, storage keys and database without proving or consumption",
    responses={503: {"model": ReadinessReport, "description": "One or more configuration preflight checks failed"}},
)
async def readiness(
    request: Request,
    response: Response,
    capability: Capability,
    target_id: OpaqueId,
    principal: Principal = Depends(TenantPrincipalDependency),
) -> ReadinessReport:
    principal.require("usage:read")
    if request.query_params:
        raise HTTPException(status_code=422, detail="Readiness does not accept query selectors")
    checks = dict(database=False, migration_history=False, storage_key=False, target_configuration=False)
    db = getattr(request.app.state, "db", None)
    if db is not None and db.is_ready:
        try:
            async with asyncio.timeout(2):
                checks["database"], checks["migration_history"] = await probe_database_readiness(
                    db, SCHEMA_VERSION, checks=checks
                )
        except Exception:
            checks["migration_history"] = False
    tested_key_provider: KeyProvider | None = None
    sem = _readiness_probe_semaphore()
    try:
        cipher = require_record_cipher(request)
        provider = getattr(cipher, "_key_provider", None)
        tested_key_provider = provider if isinstance(provider, KeyProvider) else None
        checks["storage_key"] = await _run_bounded_probe(
            sem, READINESS_PROBE_TIMEOUT_SECONDS, _probe_storage_key, cipher, principal.tenant_id
        )
    except Exception:
        checks["storage_key"] = False
    now = int(time.time())
    try:
        await _run_bounded_probe(
            sem,
            READINESS_PROBE_TIMEOUT_SECONDS,
            lambda: check_target(
                request,
                principal,
                capability,
                target_id,
                now,
                tested_key_provider=tested_key_provider,
                storage_key_ok=checks["storage_key"],
            ),
        )
        checks["target_configuration"] = True
    except Exception:
        checks["target_configuration"] = False
    ready = all(checks.values())
    response.status_code = 200 if ready else 503
    response.headers["Cache-Control"] = "no-store"
    return ReadinessReport(
        status="ready" if ready else "not_ready", capability=capability, checked_at=now, checks=checks
    )
