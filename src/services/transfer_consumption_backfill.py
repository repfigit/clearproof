# SPDX-License-Identifier: Apache-2.0
"""Resumable, authenticated backfill for the per-transfer consumption replay index."""

from __future__ import annotations

import base64
import hashlib

from pydantic import Field

from src.auth.principal import Principal
from src.protocol.canonical import record_digest
from src.protocol.transfer import Hex32, Record, Transfer, VerificationContext
from src.prover.pilot_verifier import public_signals
from src.storage.database import Database
from src.storage.pilot import PilotStore, TransferConsumptionIndexIncomplete
from src.storage.pilot_cipher import RecordCipher

CONSUMPTION_BACKFILL_PAGE_SIZE = 64

_CORE_PROOF_KEYS = (
    "credential_id",
    "proof_digest",
    "signals",
    "fact_ids",
    "transfer_digest",
    "context_digest",
)


class TransferConsumptionBackfillRequest(Record):
    after: Hex32 | None = None
    limit: int = Field(default=CONSUMPTION_BACKFILL_PAGE_SIZE, ge=1, le=CONSUMPTION_BACKFILL_PAGE_SIZE)


class TransferConsumptionBackfillPage(Record):
    validated_records: int = Field(ge=0, le=CONSUMPTION_BACKFILL_PAGE_SIZE)
    next_cursor: Hex32 | None
    index_complete: bool


def validate_retained_authorized_proof(tenant_id: str, nullifier: str, proof_id: str, stored: object) -> str:
    """Authenticate a retained authorized proof record and return its verified ``transfer_digest``.

    Accepts all three historical ``clearproof-retained-proof-v1`` formats:
    1. Initial (no recipient envelope or information approval digest).
    2. Pre-approval envelope format (``recipient_key_id`` + ``recipient_envelope``).
    3. Current format (adds ``information_signature_digest``).
    """
    if (
        not isinstance(stored, dict)
        or stored.get("schema_version") != "clearproof-retained-proof-v1"
        or any(key not in stored for key in _CORE_PROOF_KEYS)
        or not isinstance(stored.get("proof_base64"), str)
    ):
        raise ValueError("Retained authorized proof is missing required fields")
    has_envelope_fields = any(
        key in stored for key in ("recipient_key_id", "recipient_envelope", "information_signature_digest")
    )
    if has_envelope_fields and (
        "recipient_key_id" not in stored or not isinstance(stored.get("recipient_envelope"), dict)
    ):
        raise ValueError("Retained authorized proof is missing required fields")
    try:
        signals = public_signals(stored["signals"])
        proof_bytes = base64.b64decode(stored["proof_base64"], validate=True)
        transfer = Transfer.model_validate(stored["transfer"])
        context = VerificationContext.model_validate(stored["context"])
        request_payload = {key: stored[key] for key in _CORE_PROOF_KEYS}
        if has_envelope_fields:
            request_payload["recipient_key_id"] = stored["recipient_key_id"]
            if "information_signature_digest" in stored:
                request_payload["information_signature_digest"] = stored["information_signature_digest"]
            request_payload["envelope_digest"] = record_digest(
                "clearproof/pilot-envelope/v1", stored["recipient_envelope"]
            )
        expected_proof_id = record_digest("clearproof/authorized-proof/v1", request_payload)
    except Exception as exc:
        raise ValueError("Retained authorized proof failed structural validation") from exc
    if (
        format(int(signals[3]), "064x") != nullifier
        or hashlib.sha256(proof_bytes).hexdigest() != stored["proof_digest"]
        or transfer.tenant_id != tenant_id
        or context.tenant_id != tenant_id
        or stored["transfer_digest"] != transfer.digest
        or context.transfer_digest != transfer.digest
        or stored["context_digest"] != context.digest
        or expected_proof_id != proof_id
    ):
        raise ValueError("Retained authorized proof binding mismatch")
    return transfer.digest


class TransferConsumptionBackfillService:
    """Operator repair: authenticate retained pre-upgrade proofs before indexing transfer replay protection."""

    def __init__(self, db: Database, cipher: RecordCipher, principal: Principal):
        self._principal = Principal.model_validate(principal)
        self._store = PilotStore(db, cipher, self._principal)

    async def backfill_page(self, *, after: str | None = None, limit: int = CONSUMPTION_BACKFILL_PAGE_SIZE) -> dict:
        self._principal.require("tenant:admin")
        self._principal.require("proof:inspect")
        self._principal.require("evidence:decrypt")
        if type(limit) is not int or not 1 <= limit <= CONSUMPTION_BACKFILL_PAGE_SIZE:
            raise ValueError("Invalid transfer consumption backfill page")
        async with self._store.transaction() as tx:
            rows = await tx.unindexed_consumptions(after=after, limit=limit + 1)
            for nullifier, proof_id in rows[:limit]:
                stored = await tx.get("proof", proof_id)
                transfer_digest = validate_retained_authorized_proof(tx.tenant_id, nullifier, proof_id, stored)
                await tx.index_transfer_consumption(nullifier, transfer_digest)
            try:
                await tx.check_transfer_consumption_index()
                complete = True
            except TransferConsumptionIndexIncomplete:
                complete = False
        return dict(
            validated_records=min(len(rows), limit),
            next_cursor=rows[limit - 1][0] if len(rows) > limit else None,
            index_complete=complete,
        )
