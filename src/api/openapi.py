"""Document bounded JSON bodies without letting FastAPI parse them before authentication."""

from fastapi import FastAPI
from pydantic import BaseModel
from pydantic.json_schema import models_json_schema

from src.adapters.custody_webhook import CustodyWebhookPayload
from src.adapters.fireblocks import STATUS
from src.api.routes import (
    admin_api_keys,
    audit,
    authorization,
    bilateral,
    enrollment,
    events,
    pilot_proof,
    policy,
    proof_jobs,
    roots_quorum,
    sanctions_rescreen,
    transfer_sessions,
    trust_profiles,
)

# Keep the models beside their upload budgets. The handlers still own byte-level
# validation, duplicate-key rejection, signature checks and redacted errors.
_BODIES: dict[str, tuple[type[BaseModel], int]] = {
    "/pilot/admin/api-keys": (admin_api_keys.CreateApiKeyRequest, 4096),
    "/pilot/admin/api-keys/{key_id}/rotate": (admin_api_keys.RotateApiKeyBody, 1024),
    "/pilot/audit/append": (audit.WormAuditAppendRequest, 16384),
    "/pilot/audit/export": (audit.SupervisorExportRequest, 1024),
    "/pilot/evidence/export": (audit.EvidenceExportBody, 2048),
    "/pilot/proof/authorize": (authorization.AuthorizationBody, 16384),
    "/pilot/proof/backfill-consumptions": (authorization.TransferConsumptionBackfillRequest, 1024),
    "/pilot/bilateral/send": (bilateral.BilateralSendRequest, 4096),
    "/pilot/bilateral/probe": (bilateral.BilateralProbeRequest, 2048),
    "/pilot/bilateral/receive": (bilateral.SignedBilateralRequest, 131072),
    "/pilot/credential/list": (enrollment.EnrollmentPageRequest, 1024),
    "/pilot/credential/backfill": (enrollment.EnrollmentBackfillRequest, 1024),
    "/pilot/events/ingest": (events.SourceEvent, 65536),
    "/pilot/events/investigate": (events.TransferScope, 4096),
    "/pilot/events/queue": (events.QueueRequest, 4096),
    "/pilot/proof/inspect": (pilot_proof.InspectionBody, 16384),
    "/pilot/proof/evaluate": (pilot_proof.EvaluationBody, 16384),
    "/pilot/proof/observe": (pilot_proof.ObservationBody, 16384),
    "/pilot/proof/observations/read": (pilot_proof.ObservationReadBody, 1024),
    "/pilot/proof/observations/report": (pilot_proof.ObservationCohort, 16384),
    "/pilot/proof/observations/list": (pilot_proof.ObservationPageRequest, 1024),
    "/pilot/policy/diff": (policy.PolicyDiffRequest, policy.MAX_INPUT_BYTES),
    "/pilot/policy/approve": (policy.ApprovalBody, policy.MAX_INPUT_BYTES),
    "/pilot/policy/diff/stored": (policy.StoredPolicyComparison, policy.MAX_INPUT_BYTES),
    "/pilot/policy/activate": (policy.ActivationBody, policy.MAX_INPUT_BYTES),
    "/pilot/proof/jobs": (proof_jobs.GenerationBody, 2048),
    "/pilot/roots/quorum-publish": (roots_quorum.QuorumPublishRequest, 65536),
    "/pilot/roots/quorum-clear-halt": (roots_quorum.QuorumClearHaltBody, 4096),
    "/pilot/sanctions/rescreen": (sanctions_rescreen.SanctionsRescreenRequest, 262144),
    "/pilot/sessions": (transfer_sessions.CreateTransferSessionRequest, 65536),
    "/pilot/sessions/read": (transfer_sessions.TransferSessionReadRequest, 1024),
    "/pilot/profiles": (trust_profiles.TrustProfileUpsertRequest, 65536),
    "/pilot/profiles/read": (trust_profiles.TrustProfileReadRequest, 1024),
    "/pilot/custody/{integration_id}": (CustodyWebhookPayload, 65536),
}
_OPTIONAL = {"/pilot/admin/api-keys/{key_id}/rotate", "/pilot/audit/export"}


def _fireblocks_schema() -> dict:
    # Provider notifications permit additional fields. Verify the original bytes.
    data = {
        "id": {"type": "string"},
        "externalTxId": {"type": "string"},
        "assetId": {"type": "string"},
        "operation": {"const": "TRANSFER"},
        "status": {"enum": list(STATUS)},
    }
    return {
        "type": "object",
        "required": ["id", "eventType", "workspaceId", "createdAt", "data"],
        "properties": {
            "id": {"type": "string", "minLength": 1},
            "eventType": {"enum": ["transaction.created", "transaction.status.updated"]},
            "workspaceId": {"type": "string"},
            "resourceId": {"type": "string"},
            "createdAt": {"type": "integer", "minimum": 1, "description": "Unix time in milliseconds"},
            "data": {"type": "object", "required": list(data), "properties": data},
        },
    }


def _document_body(operation: dict, schema: dict, limit: int, *, required: bool = True) -> None:
    operation["requestBody"] = {
        "required": required,
        "description": f"Maximum encoded body size is {limit} bytes.",
        "x-max-body-bytes": limit,
        "content": {"application/json": {"schema": schema}},
    }
    for status, message in (("408", "Upload timed out"), ("413", "Body too large"), ("422", "Invalid input")):
        operation["responses"].setdefault(status, {"description": message})


class PilotAPI(FastAPI):
    def openapi(self) -> dict:
        if self.openapi_schema is not None:
            return self.openapi_schema
        refs, definitions = models_json_schema(
            [(model, "validation") for model, _ in _BODIES.values()],
            ref_template="#/components/schemas/Private_{model}",
        )
        schema = super().openapi()
        schemas = schema["components"]["schemas"]
        for name, definition in definitions["$defs"].items():
            schemas[f"Private_{name}"] = definition
        paths = schema["paths"]
        for path, (model, limit) in _BODIES.items():
            _document_body(paths[path]["post"], refs[model, "validation"], limit, required=path not in _OPTIONAL)
        _document_body(paths["/pilot/fireblocks/{integration_id}"]["post"], _fireblocks_schema(), 65536)
        for path, headers in (
            ("/pilot/custody/{integration_id}", ("x-clearproof-signature", "x-clearproof-timestamp")),
            ("/pilot/fireblocks/{integration_id}", ("fireblocks-webhook-signature",)),
        ):
            for name in headers:
                paths[path]["post"]["parameters"].append(
                    {"name": name, "in": "header", "required": True, "schema": {"type": "string"}}
                )
        return schema
