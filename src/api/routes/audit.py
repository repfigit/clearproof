"""Tenant-scoped WORM audit append, chain verification, and supervisor export routes."""

from __future__ import annotations

import base64
import hashlib
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi import APIRouter, Depends, HTTPException, Request, Response

from src.api.config import require_record_cipher
from src.api.middleware.principal import TenantPrincipalDependency
from src.api.middleware.rate_limit import pilot_audit_limiter
from src.api.request_body import read_private_body
from src.auth.principal import Principal
from src.protocol.transfer import Hex32, OpaqueId, Record
from src.prover.pilot_artifacts import strict_json
from src.services.evidence_export import EvidenceExportService, EvidenceRecipient
from src.services.supervisor_export import SupervisorExportRequest, SupervisorExportService
from src.storage.pilot_cipher import RecordIntegrityError
from src.storage.worm_audit import WormAuditAppendRequest, WormAuditLedger

router = APIRouter(
    prefix="/pilot/audit",
    tags=["pilot-audit"],
    dependencies=[Depends(pilot_audit_limiter)],
)

evidence_router = APIRouter(
    prefix="/pilot/evidence",
    tags=["pilot-evidence"],
    dependencies=[Depends(pilot_audit_limiter)],
)


class EvidenceExportBody(Record):
    receipt_id: Hex32
    reviewer_id: OpaqueId


def audit_time() -> int:
    return int(time.time())


def _db_and_cipher(request: Request):
    db = getattr(request.app.state, "db", None)
    if db is None or not db.is_ready:
        raise HTTPException(status_code=503, detail="Pilot database is unavailable")
    try:
        cipher = require_record_cipher(request)
    except RuntimeError:
        raise HTTPException(status_code=503, detail="Pilot encryption configuration is unavailable") from None
    return db, cipher


@router.post("/append", status_code=201, summary="Append a hash-chained encrypted entry to the tenant WORM audit log")
async def append_audit(request: Request, response: Response, principal: Principal = Depends(TenantPrincipalDependency)):
    response.headers["Cache-Control"] = "no-store"
    principal.require("events:ingest")
    principal.require("evidence:decrypt")
    if request.query_params:
        raise HTTPException(status_code=422, detail="Audit parameters belong in the private body")
    raw = await read_private_body(request, limit=16384)
    try:
        strict_json(raw, limit=16384)
        body = WormAuditAppendRequest.model_validate_json(raw)
    except (ValueError, TypeError, RecursionError):
        raise HTTPException(status_code=422, detail="Invalid audit entry input") from None
    db, cipher = _db_and_cipher(request)
    try:
        return await WormAuditLedger(db, cipher, principal).append(body)
    except (ValueError, RecordIntegrityError):
        raise HTTPException(status_code=422, detail="Audit entry could not be appended") from None


@router.post("/verify", summary="Verify contiguous hash-chain integrity of the tenant WORM audit log")
async def verify_audit(request: Request, response: Response, principal: Principal = Depends(TenantPrincipalDependency)):
    response.headers["Cache-Control"] = "no-store"
    principal.require("evidence:read")
    principal.require("evidence:decrypt")
    if request.query_params:
        raise HTTPException(status_code=422, detail="Audit verification does not accept query parameters")
    db, cipher = _db_and_cipher(request)
    try:
        return await WormAuditLedger(db, cipher, principal).verify_chain()
    except RecordIntegrityError:
        raise HTTPException(status_code=503, detail="Stored audit ledger failed AEAD integrity check") from None


@router.post("/export", summary="Export a signed, SAR-redacted FATF supervision evidence pack")
async def export_audit(request: Request, response: Response, principal: Principal = Depends(TenantPrincipalDependency)):
    response.headers["Cache-Control"] = "no-store"
    for role in ("evidence:export", "evidence:read", "evidence:decrypt"):
        principal.require(role)
    if request.query_params:
        raise HTTPException(status_code=422, detail="Export selectors belong in the private body")
    raw = await read_private_body(request, limit=1024)
    try:
        if raw in (b"", b"{}"):
            body = SupervisorExportRequest()
        else:
            strict_json(raw, limit=1024)
            body = SupervisorExportRequest.model_validate_json(raw)
    except (ValueError, TypeError, RecursionError):
        raise HTTPException(status_code=422, detail="Invalid supervisor export request") from None

    signers = getattr(request.app.state, "audit_checkpoint_signers", None)
    signer = signers.get(principal.tenant_id) if isinstance(signers, dict) else None
    if not isinstance(signer, Ed25519PrivateKey):
        raise HTTPException(status_code=503, detail="Audit checkpoint signer is unavailable")
    db, cipher = _db_and_cipher(request)
    try:
        return await SupervisorExportService(db, cipher, principal).export_pack(
            signer, exported_at=audit_time(), max_entries=body.max_entries
        )
    except ValueError:
        raise HTTPException(status_code=422, detail="Audit ledger cannot be exported") from None
    except RecordIntegrityError:
        raise HTTPException(status_code=503, detail="Stored audit ledger failed AEAD integrity check") from None


@evidence_router.post(
    "/export",
    summary="Export an HPKE-encrypted authorization evidence bundle for an approved offline reviewer",
)
async def export_evidence_bundle(
    request: Request,
    response: Response,
    principal: Principal = Depends(TenantPrincipalDependency),
):
    response.headers["Cache-Control"] = "no-store"
    principal.require("evidence:export")
    principal.require("evidence:decrypt")
    if request.query_params:
        raise HTTPException(status_code=422, detail="Evidence export selectors belong in the private body")
    raw = await read_private_body(request, limit=2048)
    try:
        strict_json(raw, limit=2048)
        body = EvidenceExportBody.model_validate_json(raw)
    except (ValueError, TypeError, RecursionError):
        raise HTTPException(status_code=422, detail="Invalid evidence export request") from None

    recipients = getattr(request.app.state, "evidence_recipients", None)
    recipient = recipients.get((principal.tenant_id, body.reviewer_id)) if isinstance(recipients, dict) else None
    if not isinstance(recipient, EvidenceRecipient):
        raise HTTPException(status_code=404, detail="Approved evidence reviewer is unavailable")
    db, cipher = _db_and_cipher(request)
    try:
        bundle = await EvidenceExportService(db, cipher, principal, recipient).export(body.receipt_id, now=audit_time())
    except ValueError:
        raise HTTPException(status_code=422, detail="Authorization evidence bundle cannot be exported") from None
    except RecordIntegrityError:
        raise HTTPException(status_code=503, detail="Stored evidence failed AEAD integrity check") from None
    return {
        "schema_version": "clearproof-encrypted-evidence-export-v1",
        "tenant_id": principal.tenant_id,
        "receipt_id": body.receipt_id,
        "reviewer_id": body.reviewer_id,
        "bundle_sha256": hashlib.sha256(bundle).hexdigest(),
        "bundle_size": len(bundle),
        "bundle_b64": base64.b64encode(bundle).decode("ascii"),
    }
