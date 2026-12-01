"""Generalized signed custody webhook adapter (BitGo, Anchorage, Coinbase Prime, custom)."""

from __future__ import annotations

import hashlib
import hmac
from typing import Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import Field, model_validator

from src.protocol.canonical import record_digest
from src.protocol.transfer import Epoch, Hex32, OpaqueId, Record
from src.prover.pilot_artifacts import strict_json
from src.reconciliation.events import SourceEvent, TransferScope

CustodyProviderKind = Literal["bitgo", "anchorage", "coinbase-prime", "custom"]
SignatureScheme = Literal["ed25519", "hmac-sha256"]

_CUSTODY_STATE_MAP: dict[str, str] = {
    "CREATED": "created",
    "PENDING_APPROVAL": "created",
    "SUBMITTED": "submitted",
    "CONFIRMED": "completed",
    "COMPLETED": "completed",
    "FAILED": "failed",
    "REJECTED": "failed",
    "CANCELLED": "cancelled",
}


class CustodyWebhookError(ValueError):
    """Custody webhook signature, freshness, or scope binding failed."""


class CustodyWebhookBinding(Record):
    provider: CustodyProviderKind
    scope: TransferScope
    source_id: OpaqueId
    provider_transfer_id: str = Field(min_length=1, max_length=128)
    asset_id: str = Field(min_length=1, max_length=128)


class CustodyWebhookPayload(Record):
    schema_version: Literal["clearproof-custody-webhook-v1"] = "clearproof-custody-webhook-v1"
    provider: CustodyProviderKind
    event_id: str = Field(min_length=1, max_length=128)
    provider_transfer_id: str = Field(min_length=1, max_length=128)
    asset_id: str = Field(min_length=1, max_length=128)
    sequence: int = Field(strict=True, ge=1, le=2**53 - 1)
    status: str = Field(min_length=1, max_length=64)
    occurred_at: Epoch

    @model_validator(mode="after")
    def known_status(self):
        if self.status not in _CUSTODY_STATE_MAP:
            raise ValueError("Unsupported custody status")
        return self


class CustodyWebhookVerifier:
    """Verifies signed custody webhook notifications and projects them to SourceEvent."""

    def __init__(
        self,
        *,
        scheme: SignatureScheme,
        key_bytes: bytes,
        max_age_seconds: int = 300,
    ):
        if scheme not in ("ed25519", "hmac-sha256"):
            raise ValueError("Unsupported webhook signature scheme")
        if type(key_bytes) is not bytes or len(key_bytes) < 32:
            raise ValueError("Webhook verification key must be at least 32 bytes")
        if scheme == "ed25519" and len(key_bytes) != 32:
            raise ValueError("Ed25519 public key must be 32 bytes")
        if type(max_age_seconds) is not int or not 1 <= max_age_seconds <= 86400:
            raise ValueError("Invalid max_age_seconds")
        self._scheme = scheme
        self._key_bytes = key_bytes
        self._max_age_seconds = max_age_seconds

    def _verify_signature(self, raw_body: bytes, signature_hex: str, timestamp: int) -> None:
        if type(signature_hex) is not str or not signature_hex:
            raise CustodyWebhookError("Missing webhook signature")
        signed_input = b"clearproof/custody-webhook/v1\0" + str(timestamp).encode("ascii") + b"\0" + raw_body
        try:
            sig_bytes = bytes.fromhex(signature_hex)
        except ValueError:
            raise CustodyWebhookError("Malformed webhook signature hex") from None
        if self._scheme == "hmac-sha256":
            expected = hmac.new(self._key_bytes, signed_input, hashlib.sha256).digest()
            if not hmac.compare_digest(expected, sig_bytes):
                raise CustodyWebhookError("HMAC-SHA256 webhook signature mismatch")
            return
        try:
            Ed25519PublicKey.from_public_bytes(self._key_bytes).verify(sig_bytes, signed_input)
        except InvalidSignature:
            raise CustodyWebhookError("Ed25519 webhook signature mismatch") from None

    def verify(
        self,
        raw_body: bytes,
        *,
        signature_hex: str,
        timestamp: int,
        binding: CustodyWebhookBinding,
        now: int,
    ) -> SourceEvent:
        binding = CustodyWebhookBinding.model_validate(binding)
        if type(raw_body) is not bytes or not 1 <= len(raw_body) <= 65536:
            raise CustodyWebhookError("Invalid webhook payload size")
        if (
            type(now) is not int
            or type(timestamp) is not int
            or not now - self._max_age_seconds <= timestamp <= now + 60
        ):
            raise CustodyWebhookError("Webhook timestamp is stale or future-dated")

        self._verify_signature(raw_body, signature_hex, timestamp)

        try:
            strict_json(raw_body, limit=65536)
            payload = CustodyWebhookPayload.model_validate_json(raw_body)
        except (ValueError, TypeError, RecursionError):
            raise CustodyWebhookError("Invalid custody webhook JSON payload") from None

        if (
            payload.provider != binding.provider
            or payload.provider_transfer_id != binding.provider_transfer_id
            or payload.asset_id != binding.asset_id
        ):
            raise CustodyWebhookError("Custody webhook does not match configured transfer binding")

        evidence_digest: Hex32 = record_digest(
            "clearproof/custody-webhook-evidence/v1",
            {
                "provider": payload.provider,
                "event_id": payload.event_id,
                "raw_sha256": hashlib.sha256(raw_body).hexdigest(),
                "timestamp": timestamp,
            },
        )
        return SourceEvent(
            scope=binding.scope,
            source_id=binding.source_id,
            source_event_id=record_digest(
                "clearproof/custody-event-id/v1",
                {"provider": payload.provider, "event_id": payload.event_id},
            ),
            source_sequence=payload.sequence,
            dimension="custody",
            state=_CUSTODY_STATE_MAP[payload.status],
            occurred_at=payload.occurred_at,
            evidence_digest=evidence_digest,
        )
