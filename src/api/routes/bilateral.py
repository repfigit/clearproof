"""Networked HTTP TRP-v3 bilateral send and receive endpoints for pilot-transfer-v3."""

from __future__ import annotations

import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import Field

from src.api.config import get_event_config, require_record_cipher
from src.api.middleware.principal import TenantPrincipalDependency
from src.api.middleware.rate_limit import pilot_bilateral_limiter, pilot_bilateral_receive_limiter
from src.api.request_body import read_private_body
from src.auth.principal import Principal
from src.protocol.bridges.trp_pilot import BilateralProtocolError, SignedBilateralRequest
from src.protocol.transfer import Record
from src.prover.pilot_artifacts import strict_json
from src.services.bilateral_transport import (
    BilateralReceiverConfig,
    BilateralReceiverService,
    BilateralSenderConfig,
    BilateralSendRequest,
    BilateralTransportError,
    BilateralTransportService,
)
from src.services.event_ingestion import EventAuthorityError, EventIngestionService
from src.storage.pilot import RecordConflict
from src.storage.pilot_cipher import RecordIntegrityError

router = APIRouter(prefix="/pilot/bilateral", tags=["pilot-bilateral"])


def bilateral_time() -> int:
    return int(time.time())


@router.post(
    "/send",
    summary="Deliver an authorized pilot-transfer-v3 receipt and HPKE envelope to a counterparty over HTTP TRP-v3",
    dependencies=[Depends(pilot_bilateral_limiter)],
)
async def send_bilateral(
    request: Request, response: Response, principal: Principal = Depends(TenantPrincipalDependency)
):
    response.headers["Cache-Control"] = "no-store"
    principal.require("events:ingest")
    principal.require("evidence:decrypt")
    if request.query_params:
        raise HTTPException(status_code=422, detail="Bilateral delivery parameters belong in the private body")
    raw = await read_private_body(request, limit=4096)
    try:
        strict_json(raw, limit=4096)
        body = BilateralSendRequest.model_validate_json(raw)
    except (ValueError, TypeError, RecursionError):
        raise HTTPException(status_code=422, detail="Invalid bilateral send request") from None

    senders = getattr(request.app.state, "bilateral_senders", None)
    sender_cfg = senders.get(principal.tenant_id) if isinstance(senders, dict) else None
    if not isinstance(sender_cfg, BilateralSenderConfig):
        raise HTTPException(status_code=503, detail="Bilateral sender configuration is unavailable")
    db = getattr(request.app.state, "db", None)
    if db is None or not db.is_ready:
        raise HTTPException(status_code=503, detail="Pilot database is unavailable")
    event_cfg = get_event_config(request)
    if event_cfg is None or event_cfg.authorities is None:
        raise HTTPException(status_code=503, detail="Event configuration is unavailable")
    try:
        events = EventIngestionService(db, require_record_cipher(request), principal, authorities=event_cfg.authorities)
        service = BilateralTransportService(events, sender_cfg)
    except (ValueError, TypeError, RuntimeError):
        raise HTTPException(status_code=503, detail="Bilateral sender configuration is unavailable") from None

    try:
        return await service.send(body, now=bilateral_time(), response_clock=bilateral_time)
    except EventAuthorityError:
        raise HTTPException(
            status_code=403, detail="Actor is outside the configured bilateral source authority"
        ) from None
    except RecordConflict:
        raise HTTPException(status_code=409, detail="Bilateral delivery sequence or idempotency conflict") from None
    except BilateralProtocolError:
        raise HTTPException(status_code=422, detail="Bilateral delivery protocol or trust checks rejected") from None
    except (BilateralTransportError, RecordIntegrityError):
        raise HTTPException(status_code=502, detail="Bilateral counterparty delivery failed") from None


class BilateralProbeRequest(Record):
    recipient_did: str = Field(min_length=1, max_length=512)


@router.post(
    "/probe",
    summary="Probe counterparty TRP-v3 peer trust and optional .well-known HPKE continuity",
    dependencies=[Depends(pilot_bilateral_limiter)],
)
async def probe_bilateral(
    request: Request, response: Response, principal: Principal = Depends(TenantPrincipalDependency)
):
    response.headers["Cache-Control"] = "no-store"
    principal.require("events:ingest")
    if request.query_params:
        raise HTTPException(status_code=422, detail="Bilateral probe parameters belong in the request body")
    raw = await read_private_body(request, limit=2048)
    try:
        strict_json(raw, limit=2048)
        body = BilateralProbeRequest.model_validate_json(raw)
    except (ValueError, TypeError, RecursionError):
        raise HTTPException(status_code=422, detail="Invalid bilateral probe request") from None

    senders = getattr(request.app.state, "bilateral_senders", None)
    sender_cfg = senders.get(principal.tenant_id) if isinstance(senders, dict) else None
    if not isinstance(sender_cfg, BilateralSenderConfig):
        raise HTTPException(status_code=503, detail="Bilateral sender configuration is unavailable")
    db = getattr(request.app.state, "db", None)
    if db is None or not db.is_ready:
        raise HTTPException(status_code=503, detail="Pilot database is unavailable")
    event_cfg = get_event_config(request)
    if event_cfg is None or event_cfg.authorities is None:
        raise HTTPException(status_code=503, detail="Event configuration is unavailable")
    try:
        events = EventIngestionService(db, require_record_cipher(request), principal, authorities=event_cfg.authorities)
        service = BilateralTransportService(events, sender_cfg)
    except (ValueError, TypeError, RuntimeError):
        raise HTTPException(status_code=503, detail="Bilateral sender configuration is unavailable") from None

    try:
        return await service.probe_peer(body.recipient_did, now=bilateral_time())
    except BilateralProtocolError:
        raise HTTPException(status_code=422, detail="Counterparty peer trust check failed") from None
    except BilateralTransportError:
        raise HTTPException(status_code=502, detail="Counterparty HPKE discovery probe failed") from None


@router.post(
    "/receive",
    summary="Receive and verify a signed peer-to-peer HTTP TRP-v3 bilateral transfer evidence message",
    dependencies=[Depends(pilot_bilateral_receive_limiter)],
)
async def receive_bilateral(request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"
    if request.query_params:
        raise HTTPException(status_code=422, detail="Bilateral message fields belong in the request body")
    raw = await read_private_body(request, limit=131072)
    try:
        strict_json(raw, limit=131072)
        signed_req = SignedBilateralRequest.model_validate_json(raw)
    except (ValueError, TypeError, RecursionError):
        raise HTTPException(status_code=422, detail="Invalid bilateral message format") from None

    receivers = getattr(request.app.state, "bilateral_receivers", None)
    receiver_cfg = receivers.get(signed_req.recipient_did) if isinstance(receivers, dict) else None
    if not isinstance(receiver_cfg, BilateralReceiverConfig):
        raise HTTPException(status_code=404, detail="Bilateral recipient is unavailable")

    try:
        service = BilateralReceiverService(receiver_cfg)
        signed_resp = await service.receive(signed_req, now=bilateral_time())
    except RecordConflict:
        raise HTTPException(status_code=409, detail="Bilateral message conflicts with retained state") from None
    except BilateralProtocolError:
        raise HTTPException(
            status_code=422, detail="Bilateral signature, envelope or evidence verification failed"
        ) from None
    except (ValueError, TypeError, RuntimeError, RecordIntegrityError):
        raise HTTPException(status_code=503, detail="Bilateral receiver is temporarily unavailable") from None
    return signed_resp.model_dump(mode="json")
