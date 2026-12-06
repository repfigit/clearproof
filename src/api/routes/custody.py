"""Authenticated generic custody webhook intake (BitGo, Anchorage, Coinbase Prime, custom)."""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass

from fastapi import APIRouter, Depends, HTTPException, Request, Response

from src.adapters.custody_webhook import CustodyWebhookBinding, CustodyWebhookError, CustodyWebhookVerifier
from src.api.middleware.principal import TenantPrincipalDependency
from src.api.middleware.rate_limit import pilot_custody_limiter
from src.api.request_body import read_private_body
from src.api.routes.events import event_service
from src.auth.principal import Principal
from src.protocol.transfer import OpaqueId
from src.services.event_ingestion import EventAuthorityError
from src.storage.pilot import RecordConflict

router = APIRouter(
    prefix="/pilot/custody",
    tags=["pilot-custody"],
    dependencies=[Depends(pilot_custody_limiter)],
)


def custody_time() -> int:
    return int(time.time())


@dataclass(frozen=True, repr=False)
class CustodyIntegrationRuntime:
    """Startup-validated custody webhook verifier and transfer binding."""

    integration_id: str
    verifier: CustodyWebhookVerifier
    binding: CustodyWebhookBinding


@router.post("/{integration_id}", summary="Verify and retain a signed custody provider webhook notification")
async def receive_custody_webhook(
    integration_id: OpaqueId,
    request: Request,
    response: Response,
    principal: Principal = Depends(TenantPrincipalDependency),
):
    response.headers["Cache-Control"] = "no-store"
    principal.require("events:ingest")
    principal.require("evidence:decrypt")
    if request.query_params:
        raise HTTPException(status_code=422, detail="Custody webhooks do not accept query parameters")

    integrations = getattr(request.app.state, "custody_integrations", None)
    if not isinstance(integrations, dict):
        raise HTTPException(status_code=503, detail="Custody webhook configuration is unavailable")
    runtime = integrations.get((principal.tenant_id, integration_id))
    if not isinstance(runtime, CustodyIntegrationRuntime):
        raise HTTPException(status_code=404, detail="Custody integration is unavailable")

    sig_headers = request.headers.getlist("x-clearproof-signature")
    ts_headers = request.headers.getlist("x-clearproof-timestamp")
    if len(sig_headers) != 1 or len(ts_headers) != 1:
        raise HTTPException(status_code=401, detail="Single webhook signature and timestamp headers are required")
    try:
        timestamp = int(ts_headers[0])
    except ValueError:
        raise HTTPException(status_code=401, detail="Invalid webhook timestamp header") from None

    raw = await read_private_body(request, limit=65536)
    now = custody_time()
    try:
        source_event = runtime.verifier.verify(
            raw,
            signature_hex=sig_headers[0],
            timestamp=timestamp,
            binding=runtime.binding,
            now=now,
        )
    except CustodyWebhookError:
        raise HTTPException(
            status_code=422, detail="Custody webhook signature, freshness, or binding rejected"
        ) from None

    service = event_service(request, principal, ingestion=True)
    evidence = {
        "schema_version": "clearproof-custody-webhook-evidence-v1",
        "integration_id": integration_id,
        "provider": runtime.binding.provider,
        "timestamp": timestamp,
        "signature": sig_headers[0],
        "raw_sha256": hashlib.sha256(raw).hexdigest(),
    }
    try:
        retained = await service._ingest_with_evidence(source_event, now=now, evidence=(evidence,), method="custody")
    except EventAuthorityError:
        raise HTTPException(status_code=403, detail="Relay actor is outside the configured source authority") from None
    except RecordConflict:
        raise HTTPException(status_code=409, detail="Custody webhook conflicts with retained evidence") from None
    except (ValueError, TypeError):
        raise HTTPException(status_code=422, detail="Custody webhook cannot be retained") from None

    return {
        "schema_version": "clearproof-custody-intake-v1",
        "integration_id": integration_id,
        "provider": runtime.binding.provider,
        **retained,
    }
