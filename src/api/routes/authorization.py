"""Explicit local authorization, distinct from observation and fund execution."""

import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response

from src.api.config import require_record_cipher
from src.api.middleware.principal import TenantPrincipalDependency
from src.api.middleware.rate_limit import pilot_authorization_limiter
from src.api.request_body import read_private_body
from src.api.routes.pilot_proof import EvaluationBody, inspection_time, prepare_inspection
from src.auth.principal import Principal
from src.policy.fact_approval import FactTrustStore
from src.protocol.decision_attestation import DecisionSigner
from src.protocol.information_approval import InformationTrustStore
from src.protocol.transfer import OpaqueId
from src.prover.pilot_artifacts import strict_json
from src.prover.pilot_verifier import PairingCapacityExceeded
from src.sar.pilot_envelope import RecipientTrustStore
from src.services.authorization_input import SealedAuthorizationInformation
from src.services.enrollment import EnrollmentNotFound
from src.services.proof_authorization import AuthorizationRejected, ProofAuthorizationService
from src.services.targets import AuthorizationTarget
from src.services.transfer_consumption_backfill import (
    TransferConsumptionBackfillPage,
    TransferConsumptionBackfillRequest,
    TransferConsumptionBackfillService,
)
from src.storage.pilot import RecordConflict, ReplayConflict, TransferConsumptionIndexIncomplete
from src.storage.pilot_cipher import RecordIntegrityError

_DEFAULT_INSPECTION_TIME = inspection_time


def _authorization_commit_clock() -> int | float:
    """Use subsecond wall time in production while honoring monkeypatched ``inspection_time``."""
    return time.time() if inspection_time is _DEFAULT_INSPECTION_TIME else inspection_time()


router = APIRouter(
    prefix="/pilot/proof",
    tags=["pilot-authorization"],
    dependencies=[Depends(pilot_authorization_limiter)],
)


class AuthorizationBody(EvaluationBody):
    idempotency_key: OpaqueId


@router.post("/authorize", summary="Consume a local pilot authorization or retrieve its exact retry receipt")
async def authorize_proof(request: Request, principal: Principal = Depends(TenantPrincipalDependency)):
    for role in ("proof:consume", "proof:generate", "proof:inspect", "policy:read", "evidence:decrypt"):
        principal.require(role)
    if request.query_params:
        raise HTTPException(status_code=422, detail="Authorization selectors belong in the private body")
    service, target, body, proof, signals = await prepare_inspection(
        request,
        principal,
        AuthorizationBody,
        ProofAuthorizationService,
        target_attribute="pilot_authorization_targets",
        target_type=AuthorizationTarget,
    )
    try:
        if not all(
            (
                isinstance(target.fact_trust, FactTrustStore),
                isinstance(target.information_trust, InformationTrustStore),
                isinstance(target.decision_signer, DecisionSigner),
                isinstance(target.recipient_trust, RecipientTrustStore),
                isinstance(target.information, SealedAuthorizationInformation),
            )
        ):
            raise ValueError("Missing authorization authority")
        if target.verifier.artifacts.manifest.assurance != "development-unapproved":
            raise ValueError("Unsupported authorization assurance")
        cipher = require_record_cipher(request)
        pii, approval = await cipher.run(
            target.information.open,
            cipher,
            tenant_id=principal.tenant_id,
            target_id=body.target_id,
        )
    except (KeyError, ValueError, RuntimeError, TypeError, RecordIntegrityError):
        raise HTTPException(status_code=503, detail="Pilot authorization configuration is unavailable") from None
    try:
        now_sample = _authorization_commit_clock()
        receipt = await service.authorize(
            body.credential_id,
            proof,
            signals,
            body.fact_ids,
            fact_trust=target.fact_trust,
            pii=pii,
            information_approval=approval,
            information_trust=target.information_trust,
            decision_signer=target.decision_signer,
            recipient_trust=target.recipient_trust,
            recipient_key_id=target.recipient_key_id,
            idempotency_key=body.idempotency_key,
            now=int(now_sample),
            commit_clock=_authorization_commit_clock,
        )
    except PairingCapacityExceeded:
        raise HTTPException(
            status_code=503, detail="Pilot pairing capacity is temporarily unavailable", headers={"Retry-After": "1"}
        ) from None
    except (RecordConflict, ReplayConflict):
        raise HTTPException(status_code=409, detail="Authorization request or consumption conflict") from None
    except EnrollmentNotFound:
        raise HTTPException(status_code=404, detail="Pilot enrollment is unavailable") from None
    except TransferConsumptionIndexIncomplete:
        raise HTTPException(
            status_code=503,
            detail="Transfer consumption replay index is incomplete; validated backfill is required",
        ) from None
    except (AuthorizationRejected, ValueError, TypeError, RuntimeError):
        raise HTTPException(status_code=422, detail="Current authorization input or trust checks rejected") from None
    except RecordIntegrityError:
        raise HTTPException(status_code=503, detail="Stored authorization evidence cannot be read") from None
    return {
        "schema_version": "clearproof-authorization-response-v1",
        "scope": "recorded-local-authorization",
        "assurance": "development-unapproved",
        "receipt": receipt,
    }


@router.post(
    "/backfill-consumptions",
    summary="Validate and index one page of pre-upgrade transfer consumptions",
)
async def backfill_transfer_consumptions(
    request: Request,
    response: Response,
    principal: Principal = Depends(TenantPrincipalDependency),
) -> TransferConsumptionBackfillPage:
    response.headers["Cache-Control"] = "no-store"
    principal.require("tenant:admin")
    principal.require("proof:inspect")
    principal.require("evidence:decrypt")
    if request.query_params:
        raise HTTPException(status_code=422, detail="Backfill selectors belong in the private body")
    raw = await read_private_body(request, limit=1024)
    try:
        strict_json(raw, limit=1024)
        page = TransferConsumptionBackfillRequest.model_validate_json(raw)
    except (ValueError, TypeError, RecursionError):
        raise HTTPException(status_code=422, detail="Invalid transfer consumption backfill page") from None
    db = getattr(request.app.state, "db", None)
    if db is None or not db.is_ready:
        raise HTTPException(status_code=503, detail="Pilot database is unavailable")
    try:
        service = TransferConsumptionBackfillService(db, require_record_cipher(request), principal)
        return TransferConsumptionBackfillPage(**await service.backfill_page(after=page.after, limit=page.limit))
    except ReplayConflict:
        raise HTTPException(
            status_code=409,
            detail="Pre-upgrade duplicate transfer authorization conflict detected during backfill",
        ) from None
    except (KeyError, ValueError, TypeError, RuntimeError, TimeoutError, RecordConflict, RecordIntegrityError):
        raise HTTPException(status_code=503, detail="Transfer consumption backfill is unavailable") from None
