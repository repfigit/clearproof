"""Networked bilateral HTTP TRP-v3 delivery and receiving services for pilot-transfer-v3."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pydantic import Field

from src.protocol.bridges.trp_pilot import (
    BilateralOutcome,
    BilateralPeerTrustStore,
    BilateralProtocolError,
    SignedBilateralRequest,
    SignedBilateralResponse,
    build_trp_pilot_payload,
    sign_bilateral_request,
    sign_bilateral_response,
    verify_and_open_bilateral_request,
)
from src.protocol.canonical import record_digest
from src.protocol.decision_attestation import DecisionTrustStore
from src.protocol.discovery import DiscoveryClient, DiscoveryError
from src.protocol.discovery_profile import parse_target
from src.protocol.information_approval import InformationTrustStore
from src.protocol.transfer import Hex32, OpaqueId, Record, Transfer, VerificationContext
from src.prover.pilot_artifacts import strict_json
from src.reconciliation.events import SourceEvent, TransferScope
from src.sar.hpke_envelope import derive_key_id
from src.sar.pilot_envelope import RecipientTrustStore
from src.services.event_ingestion import EventIngestionService


class BilateralTransportError(RuntimeError):
    """Network, HTTP, or counterparty discovery failure during bilateral delivery."""


class BilateralSendRequest(Record):
    receipt_id: Hex32
    delivery_id: OpaqueId
    source_sequence: int = Field(strict=True, ge=1, le=2**53 - 1)
    recipient_did: str = Field(max_length=512)


@dataclass(frozen=True, repr=False)
class BilateralSenderConfig:
    """Operator-configured outbound bilateral TRP-v3 settings for one tenant."""

    sender_did: str
    signing_key: Ed25519PrivateKey
    peer_trust: BilateralPeerTrustStore
    source_id: str
    scope: TransferScope
    discovery_client: DiscoveryClient | None = None
    http_transport: httpx.AsyncBaseTransport | None = None
    timeout_seconds: float = 15.0


@dataclass(frozen=True, repr=False)
class BilateralReceiverConfig:
    """Operator-configured inbound bilateral TRP-v3 receiver for one beneficiary VASP."""

    recipient_did: str
    signing_key: Ed25519PrivateKey
    peer_trust: BilateralPeerTrustStore
    transfer: Transfer
    context: VerificationContext
    decision_trust: DecisionTrustStore
    information_trust: InformationTrustStore
    recipient_trust: RecipientTrustStore
    private_keys: dict[str, bytes]
    source_id: str
    disposition_policy: Callable[[dict], tuple[BilateralOutcome, str]] | None = None
    events: EventIngestionService | None = None


class BilateralTransportService:
    """Delivers signed pilot-transfer-v3 TRP-v3 messages over HTTP and retains signed outcomes."""

    def __init__(self, events: EventIngestionService, config: BilateralSenderConfig):
        if events.principal.tenant_id != config.scope.tenant_id:
            raise ValueError("Bilateral sender scope differs from authenticated tenant")
        if parse_target(config.sender_did).did != config.sender_did:
            raise ValueError("Bilateral sender DID must be canonical")
        self.events = events
        self.config = config

    async def send(self, request: BilateralSendRequest, *, now: int) -> dict:
        self.events.principal.require("events:ingest")
        self.events.principal.require("evidence:decrypt")
        request = BilateralSendRequest.model_validate(request)
        if type(now) is not int or now < 0:
            raise ValueError("Invalid bilateral delivery clock")
        peer = self.config.peer_trust.lookup_peer(request.recipient_did, now=now)

        # Read retained receipt & proof outside the network call (never hold tenant advisory lock over HTTP).
        receipt = await self.events.store.get("receipt", request.receipt_id)
        if receipt is None:
            raise BilateralProtocolError("Authorized receipt is unavailable for bilateral delivery")
        record = await self.events.store.get("proof", receipt["proof_id"])
        if record is None:
            raise BilateralProtocolError("Authorized proof evidence is unavailable for bilateral delivery")

        # Optional live .well-known/clearproof.json HPKE key continuity check before transmission.
        if self.config.discovery_client is not None:
            try:
                discovered_key = await self.config.discovery_client.resolve_hpke_public_key(request.recipient_did)
            except DiscoveryError as exc:
                raise BilateralTransportError("Counterparty HPKE discovery failed") from exc
            if derive_key_id(discovered_key) != receipt["recipient_key_id"]:
                raise BilateralProtocolError("Discovered counterparty HPKE key does not match authorized envelope")

        payload = build_trp_pilot_payload(record, {**receipt, "receipt_id": request.receipt_id})
        signed_req = sign_bilateral_request(
            payload,
            sender_did=self.config.sender_did,
            recipient_did=request.recipient_did,
            sent_at=now,
            signing_key=self.config.signing_key,
        )

        try:
            async with httpx.AsyncClient(
                transport=self.config.http_transport,
                follow_redirects=False,
                timeout=self.config.timeout_seconds,
            ) as client:
                http_response = await client.post(
                    peer.endpoint,
                    content=signed_req.canonical_bytes(),
                    headers={"Content-Type": "application/json", "Accept": "application/json"},
                )
        except httpx.HTTPError as exc:
            raise BilateralTransportError("Bilateral counterparty HTTP delivery failed") from exc

        if http_response.status_code != 200:
            raise BilateralTransportError(
                f"Bilateral counterparty rejected delivery with HTTP {http_response.status_code}"
            )

        try:
            strict_json(http_response.content, limit=65536)
            signed_resp = SignedBilateralResponse.model_validate_json(http_response.content)
        except (ValueError, TypeError, RecursionError):
            raise BilateralProtocolError("Invalid bilateral counterparty response payload") from None

        self.config.peer_trust.verify_response(
            signed_resp,
            expected_request_id=signed_req.request_id,
            expected_receipt_id=request.receipt_id,
            expected_responder_did=request.recipient_did,
            now=now,
        )

        key = record_digest(
            "clearproof/bilateral-trp-delivery/v3",
            {"source_id": self.config.source_id, "delivery_id": request.delivery_id},
        )
        evidence = {
            "schema_version": "clearproof-bilateral-trp-evidence-v3",
            "request_id": signed_req.request_id,
            "receipt_id": request.receipt_id,
            "responder_did": signed_resp.responder_did,
            "response": signed_resp.model_dump(mode="json"),
        }
        evidence_digest = record_digest("clearproof/provider-evidence/v1", evidence)
        source_event = SourceEvent(
            scope=self.config.scope,
            source_id=self.config.source_id,
            source_event_id=key,
            source_sequence=request.source_sequence,
            dimension="counterparty",
            state=signed_resp.outcome,
            occurred_at=signed_resp.responded_at,
            evidence_digest=evidence_digest,
        )
        retained = await self.events._ingest_with_evidence(source_event, now=now, evidence=(evidence,))
        return {
            "schema_version": "clearproof-bilateral-delivery-v3",
            "request_id": signed_req.request_id,
            "receipt_id": request.receipt_id,
            "event_id": retained["event_id"],
            "outcome": signed_resp.outcome,
            "reason": signed_resp.reason,
            "responder_did": signed_resp.responder_did,
            "source_authenticity": "signed-bilateral-trp-v3",
            "authorization": "not-created",
            "execution": "not-requested",
        }


class BilateralReceiverService:
    """Verifies inbound signed TRP-v3 messages, decrypts HPKE v2 envelopes, and signs responses."""

    def __init__(self, config: BilateralReceiverConfig):
        if parse_target(config.recipient_did).did != config.recipient_did:
            raise ValueError("Bilateral receiver DID must be canonical")
        self.config = config

    async def receive(
        self,
        signed_request: SignedBilateralRequest,
        *,
        now: int,
        source_sequence: int = 1,
    ) -> SignedBilateralResponse:
        verified = verify_and_open_bilateral_request(
            signed_request,
            peer_trust=self.config.peer_trust,
            transfer=self.config.transfer,
            context=self.config.context,
            decision_trust=self.config.decision_trust,
            information_trust=self.config.information_trust,
            recipient_trust=self.config.recipient_trust,
            private_keys=self.config.private_keys,
            expected_recipient_did=self.config.recipient_did,
            now=now,
        )
        if self.config.disposition_policy is not None:
            outcome, reason = self.config.disposition_policy(verified)
        else:
            outcome, reason = "accepted", "verified-bilateral-evidence"

        response = sign_bilateral_response(
            request_id=verified["request_id"],
            receipt_id=verified["receipt_id"],
            responder_did=self.config.recipient_did,
            sender_did=verified["sender_did"],
            responded_at=now,
            outcome=outcome,
            reason=reason,
            signing_key=self.config.signing_key,
        )

        if self.config.events is not None:
            scope = TransferScope(
                tenant_id=self.config.events.principal.tenant_id,
                transfer_id=self.config.transfer.transfer_id,
                chain_id=self.config.context.deployment_chain_id,
                registry_address=self.config.context.deployment_address,
            )
            evidence = {
                "schema_version": "clearproof-bilateral-trp-inbound-v3",
                "verified": verified,
                "response": response.model_dump(mode="json"),
            }
            source_event = SourceEvent(
                scope=scope,
                source_id=self.config.source_id,
                source_event_id=verified["request_id"],
                source_sequence=source_sequence,
                dimension="counterparty",
                state=outcome,
                occurred_at=now,
                evidence_digest=record_digest("clearproof/provider-evidence/v1", evidence),
            )
            await self.config.events._ingest_with_evidence(source_event, now=now, evidence=(evidence,))

        return response
