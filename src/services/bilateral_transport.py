"""Networked bilateral HTTP TRP-v3 delivery and receiving services for pilot-transfer-v3."""

from __future__ import annotations

import asyncio
import inspect
import math
from dataclasses import dataclass
from typing import Awaitable, Callable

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
from src.storage.bilateral_replay import BilateralReplayStore
from src.storage.pilot import RecordConflict

MAX_BILATERAL_RESPONSE_BYTES = 65536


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
    scope: TransferScope | None = None
    discovery_client: DiscoveryClient | None = None
    http_transport: httpx.AsyncBaseTransport | None = None
    timeout_seconds: float = 15.0
    max_clock_skew_seconds: int = 5


TransferResolver = Callable[
    [SignedBilateralRequest],
    tuple[Transfer, VerificationContext] | Awaitable[tuple[Transfer, VerificationContext]],
]


@dataclass(frozen=True, repr=False)
class BilateralReceiverConfig:
    """Operator-configured inbound bilateral TRP-v3 receiver for one beneficiary VASP.

    Supports either a single static ``(transfer, context)`` or dynamic multi-transfer
    routing via ``transfers_by_digest`` (keyed by ``transfer_digest``) or ``transfer_resolver``.
    """

    recipient_did: str
    signing_key: Ed25519PrivateKey
    peer_trust: BilateralPeerTrustStore
    decision_trust: DecisionTrustStore
    information_trust: InformationTrustStore
    recipient_trust: RecipientTrustStore
    private_keys: dict[str, bytes]
    source_id: str
    transfer: Transfer | None = None
    context: VerificationContext | None = None
    transfers_by_digest: dict[str, tuple[Transfer, VerificationContext]] | None = None
    transfer_resolver: TransferResolver | None = None
    disposition_policy: Callable[[dict], tuple[BilateralOutcome, str]] | None = None
    events: EventIngestionService | None = None
    seen_request_ids: set[str] | None = None
    replay_store: BilateralReplayStore | None = None
    max_clock_skew_seconds: int = 5


class BilateralTransportService:
    """Delivers signed pilot-transfer-v3 TRP-v3 messages over HTTP and retains signed outcomes."""

    def __init__(self, events: EventIngestionService, config: BilateralSenderConfig):
        if config.scope is not None and events.principal.tenant_id != config.scope.tenant_id:
            raise ValueError("Bilateral sender scope differs from authenticated tenant")
        if parse_target(config.sender_did).did != config.sender_did:
            raise ValueError("Bilateral sender DID must be canonical")
        if (
            isinstance(config.timeout_seconds, bool)
            or not isinstance(config.timeout_seconds, (int, float))
            or not math.isfinite(config.timeout_seconds)
            or config.timeout_seconds <= 0
        ):
            raise ValueError("Bilateral timeout_seconds must be a positive finite number")
        if type(config.max_clock_skew_seconds) is not int or not 0 <= config.max_clock_skew_seconds <= 300:
            raise ValueError("Bilateral max_clock_skew_seconds must be an integer between 0 and 300")
        self.events = events
        self.config = config

    async def probe_peer(self, recipient_did: str, *, now: int) -> dict:
        """Check counterparty peer trust authority and optional live .well-known HPKE continuity."""
        self.events.principal.require("events:ingest")
        if type(now) is not int or now < 0:
            raise ValueError("Invalid bilateral probe clock")
        peer = self.config.peer_trust.lookup_peer(recipient_did, now=now)
        hpke_key_id: str | None = None
        discovery_checked = False
        if self.config.discovery_client is not None:
            try:
                discovered_key = await self.config.discovery_client.resolve_hpke_public_key(recipient_did)
            except DiscoveryError as exc:
                raise BilateralTransportError("Counterparty HPKE discovery failed") from exc
            hpke_key_id = derive_key_id(discovered_key)
            discovery_checked = True
        return {
            "schema_version": "clearproof-bilateral-probe-v1",
            "reachable": True,
            "recipient_did": peer.peer_did,
            "endpoint": peer.endpoint,
            "peer_key_id": peer.key_id,
            "discovery_checked": discovery_checked,
            "hpke_key_id": hpke_key_id,
            "checked_at": now,
        }

    def _resolve_scope(self, record: dict) -> TransferScope:
        transfer_data = record.get("transfer")
        context_data = record.get("context")
        if not isinstance(transfer_data, dict) or not isinstance(context_data, dict):
            raise BilateralProtocolError("Retained proof record lacks transfer/context for scope verification")
        scope = TransferScope(
            tenant_id=transfer_data["tenant_id"],
            transfer_id=transfer_data["transfer_id"],
            chain_id=str(context_data["deployment_chain_id"]),
            registry_address=context_data["deployment_address"],
        )
        if scope.tenant_id != self.events.principal.tenant_id:
            raise BilateralProtocolError("Bilateral scope tenant differs from authenticated principal")
        if self.config.scope is not None and scope != self.config.scope:
            raise BilateralProtocolError("Retained proof scope does not match configured bilateral sender scope")
        return scope

    async def send(
        self,
        request: BilateralSendRequest,
        *,
        now: int,
        response_clock: Callable[[], int] | None = None,
    ) -> dict:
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

        # Resolve scope and verify outbound source authority BEFORE intent retention, discovery, or network disclosure.
        scope = self._resolve_scope(record)
        self.events.require_authority(
            scope,
            source_id=self.config.source_id,
            dimension="counterparty",
            occurred_at=now,
            now=now,
            method="bilateral",
        )

        payload = build_trp_pilot_payload(record, {**receipt, "receipt_id": request.receipt_id})
        signed_req = sign_bilateral_request(
            payload,
            sender_did=self.config.sender_did,
            recipient_did=request.recipient_did,
            sent_at=now,
            signing_key=self.config.signing_key,
        )

        key = record_digest(
            "clearproof/bilateral-trp-delivery/v3",
            {"source_id": self.config.source_id, "delivery_id": request.delivery_id},
        )
        intent_binding = {
            "delivery_id": request.delivery_id,
            "request_id": signed_req.request_id,
            "receipt_id": request.receipt_id,
            "recipient_did": request.recipient_did,
            "source_sequence": request.source_sequence,
        }
        async with self.events.store.transaction() as tx:
            existing_intent = await tx.read("bilateral-intent", key)
            if existing_intent is not None:
                if existing_intent.value.get("binding") != intent_binding:
                    raise RecordConflict("Bilateral delivery_id belongs to a different request")
                if existing_intent.value.get("status") == "completed":
                    return dict(existing_intent.value["result"])
                intent_revision = existing_intent.revision
            else:
                intent_revision = await tx.put(
                    "bilateral-intent",
                    key,
                    {
                        "schema_version": "clearproof-bilateral-intent-v3",
                        "status": "pending",
                        "binding": intent_binding,
                        "created_at": now,
                    },
                )

        # Bound the entire external network delivery (optional discovery + HTTP POST + raw body stream)
        # under one total timeout, and reject compressed responses so a gzip bomb cannot bypass the 64 KiB cap.
        try:
            async with asyncio.timeout(self.config.timeout_seconds):
                if self.config.discovery_client is not None:
                    try:
                        discovered_key = await self.config.discovery_client.resolve_hpke_public_key(
                            request.recipient_did
                        )
                    except DiscoveryError as exc:
                        raise BilateralTransportError("Counterparty HPKE discovery failed") from exc
                    if derive_key_id(discovered_key) != receipt["recipient_key_id"]:
                        raise BilateralProtocolError(
                            "Discovered counterparty HPKE key does not match authorized envelope"
                        )

                async with httpx.AsyncClient(
                    transport=self.config.http_transport,
                    follow_redirects=False,
                    timeout=self.config.timeout_seconds,
                ) as client:
                    stream_ctx = client.stream(
                        "POST",
                        peer.endpoint,
                        content=signed_req.canonical_bytes(),
                        headers={
                            "Content-Type": "application/json",
                            "Accept": "application/json",
                            "Accept-Encoding": "identity",
                        },
                    )
                    async with stream_ctx as http_response:
                        if http_response.status_code != 200:
                            raise BilateralTransportError(
                                f"Bilateral counterparty rejected delivery with HTTP {http_response.status_code}"
                            )
                        encodings = [
                            part.strip().lower()
                            for header_val in http_response.headers.get_list("content-encoding")
                            for part in header_val.split(",")
                            if part.strip()
                        ]
                        if any(enc != "identity" for enc in encodings):
                            raise BilateralProtocolError("Compressed bilateral counterparty responses are unsupported")
                        content_length = http_response.headers.get("content-length")
                        if content_length is not None:
                            try:
                                declared_length = int(content_length)
                            except ValueError:
                                raise BilateralProtocolError(
                                    "Invalid bilateral counterparty response payload"
                                ) from None
                            if declared_length < 0 or declared_length > MAX_BILATERAL_RESPONSE_BYTES:
                                raise BilateralProtocolError("Invalid bilateral counterparty response payload")
                        if http_response.is_stream_consumed:
                            response_body = http_response.content
                            if len(response_body) > MAX_BILATERAL_RESPONSE_BYTES:
                                raise BilateralProtocolError("Invalid bilateral counterparty response payload")
                        else:
                            chunks = bytearray()
                            async for chunk in http_response.aiter_raw():
                                if len(chunks) + len(chunk) > MAX_BILATERAL_RESPONSE_BYTES:
                                    raise BilateralProtocolError("Invalid bilateral counterparty response payload")
                                chunks.extend(chunk)
                            response_body = bytes(chunks)
        except (httpx.HTTPError, TimeoutError) as exc:
            raise BilateralTransportError("Bilateral counterparty HTTP delivery failed") from exc

        try:
            strict_json(response_body, limit=MAX_BILATERAL_RESPONSE_BYTES)
            signed_resp = SignedBilateralResponse.model_validate_json(response_body)
        except (ValueError, TypeError, RecursionError):
            raise BilateralProtocolError("Invalid bilateral counterparty response payload") from None

        received_at = now if response_clock is None else response_clock()
        if type(received_at) is not int or not now <= received_at < 2**53:
            raise BilateralProtocolError("Invalid bilateral response clock")

        self.config.peer_trust.verify_response(
            signed_resp,
            expected_request_id=signed_req.request_id,
            expected_receipt_id=request.receipt_id,
            expected_responder_did=request.recipient_did,
            now=received_at,
            max_clock_skew_seconds=self.config.max_clock_skew_seconds,
        )

        evidence = {
            "schema_version": "clearproof-bilateral-trp-evidence-v3",
            "request_id": signed_req.request_id,
            "receipt_id": request.receipt_id,
            "responder_did": signed_resp.responder_did,
            "response": signed_resp.model_dump(mode="json"),
        }
        evidence_digest = record_digest("clearproof/provider-evidence/v1", evidence)
        # Preserve the peer's exact signed responded_at inside evidence while clamping
        # local SourceEvent.occurred_at into our local delivery window [now, received_at]
        # so neither minor backward nor forward peer skew triggers EventAuthorityError.
        observed_occurred_at = max(now, min(signed_resp.responded_at, received_at))
        source_event = SourceEvent(
            scope=scope,
            source_id=self.config.source_id,
            source_event_id=key,
            source_sequence=request.source_sequence,
            dimension="counterparty",
            state=signed_resp.outcome,
            occurred_at=observed_occurred_at,
            evidence_digest=evidence_digest,
        )
        event, evidence_ids = self.events._prepare_ingestion(
            source_event, now=received_at, evidence=(evidence,), method="bilateral"
        )
        async with self.events.store.transaction() as tx:
            latest_intent = await tx.read("bilateral-intent", key)
            if (
                latest_intent is not None
                and latest_intent.value.get("binding") == intent_binding
                and latest_intent.value.get("status") == "completed"
            ):
                return dict(latest_intent.value["result"])
            retained = await self.events._ingest_transaction(
                tx, event, evidence=(evidence,), evidence_ids=evidence_ids, method="bilateral"
            )
            result = {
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
            await tx.put(
                "bilateral-intent",
                key,
                {
                    "schema_version": "clearproof-bilateral-intent-v3",
                    "status": "completed",
                    "binding": intent_binding,
                    "completed_at": received_at,
                    "result": result,
                },
                expected_revision=intent_revision,
            )
            return result


class BilateralReceiverService:
    """Verifies inbound signed TRP-v3 messages, decrypts HPKE v2 envelopes, and signs responses."""

    def __init__(self, config: BilateralReceiverConfig):
        if parse_target(config.recipient_did).did != config.recipient_did:
            raise ValueError("Bilateral receiver DID must be canonical")
        if type(config.max_clock_skew_seconds) is not int or not 0 <= config.max_clock_skew_seconds <= 300:
            raise ValueError("Bilateral max_clock_skew_seconds must be an integer between 0 and 300")
        self.config = config

    async def _resolve_transfer_and_context(
        self, signed_request: SignedBilateralRequest
    ) -> tuple[Transfer, VerificationContext]:
        if self.config.transfer_resolver is not None:
            resolved = self.config.transfer_resolver(signed_request)
            if inspect.isawaitable(resolved):
                resolved = await resolved
            return resolved
        if self.config.transfers_by_digest is not None:
            receipt = signed_request.payload.get("receipt") if isinstance(signed_request.payload, dict) else None
            transfer_digest = receipt.get("transfer_digest") if isinstance(receipt, dict) else None
            pair = self.config.transfers_by_digest.get(transfer_digest) if isinstance(transfer_digest, str) else None
            if pair is None:
                raise BilateralProtocolError("No matching beneficiary transfer context for inbound bilateral request")
            return pair
        if self.config.transfer is not None and self.config.context is not None:
            return self.config.transfer, self.config.context
        raise BilateralProtocolError("Bilateral receiver lacks transfer/context resolver configuration")

    @staticmethod
    def _recover_cached_response(
        cached: dict | None,
        *,
        expected_sender_did: str,
        expected_request_digest: str,
    ) -> SignedBilateralResponse:
        if (
            cached is not None
            and cached.get("sender_did") == expected_sender_did
            and cached.get("request_digest") == expected_request_digest
            and isinstance(cached.get("response_json"), str)
            and cached["response_json"]
        ):
            try:
                return SignedBilateralResponse.model_validate_json(cached["response_json"])
            except (ValueError, TypeError):
                pass
        raise BilateralProtocolError("Duplicate bilateral request_id replay rejected")

    async def receive(
        self,
        signed_request: SignedBilateralRequest,
        *,
        now: int,
        source_sequence: int = 1,
    ) -> SignedBilateralResponse:
        # Authenticate recipient and sender signature BEFORE replay-cache access or resolver work.
        signed_request = SignedBilateralRequest.model_validate(signed_request)
        if signed_request.recipient_did != self.config.recipient_did:
            raise BilateralProtocolError("Bilateral request recipient DID mismatch")
        self.config.peer_trust.verify_request(
            signed_request, now=now, max_clock_skew_seconds=self.config.max_clock_skew_seconds
        )

        # Recover persisted signed acknowledgment on authenticated exact retry BEFORE receipt-expiry
        # enforcement so a lost ack can still be recovered after receipt["expires_at"] passes.
        raw_receipt_id = signed_request.payload.get("receipt_id") if isinstance(signed_request.payload, dict) else None
        early_binding = (
            record_digest(
                "clearproof/bilateral-retry-binding/v3",
                {
                    "sender_did": signed_request.sender_did,
                    "recipient_did": self.config.recipient_did,
                    "request_id": signed_request.request_id,
                    "receipt_id": raw_receipt_id,
                },
            )
            if isinstance(raw_receipt_id, str)
            else None
        )
        if self.config.replay_store is not None:
            cached = await self.config.replay_store.get_cached_response(
                self.config.recipient_did, signed_request.request_id
            )
            if cached is not None:
                if early_binding is None:
                    raise BilateralProtocolError("Duplicate bilateral request_id replay rejected")
                return self._recover_cached_response(
                    cached,
                    expected_sender_did=signed_request.sender_did,
                    expected_request_digest=early_binding,
                )

        transfer, context = await self._resolve_transfer_and_context(signed_request)
        verified = verify_and_open_bilateral_request(
            signed_request,
            peer_trust=self.config.peer_trust,
            transfer=transfer,
            context=context,
            decision_trust=self.config.decision_trust,
            information_trust=self.config.information_trust,
            recipient_trust=self.config.recipient_trust,
            private_keys=self.config.private_keys,
            expected_recipient_did=self.config.recipient_did,
            now=now,
            max_clock_skew_seconds=self.config.max_clock_skew_seconds,
        )
        retry_binding = record_digest(
            "clearproof/bilateral-retry-binding/v3",
            {
                "sender_did": verified["sender_did"],
                "recipient_did": self.config.recipient_did,
                "request_id": verified["request_id"],
                "receipt_id": verified["receipt_id"],
            },
        )
        if self.config.seen_request_ids is not None and verified["request_id"] in self.config.seen_request_ids:
            raise BilateralProtocolError("Duplicate bilateral request_id replay rejected")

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
        response_json = response.canonical_bytes().decode("utf-8")

        if self.config.events is not None:
            scope = TransferScope(
                tenant_id=self.config.events.principal.tenant_id,
                transfer_id=transfer.transfer_id,
                chain_id=context.deployment_chain_id,
                registry_address=context.deployment_address,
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
            event, evidence_ids = self.config.events._prepare_ingestion(
                source_event, now=now, evidence=(evidence,), method="bilateral"
            )
            async with self.config.events.store.transaction() as tx:
                if self.config.replay_store is not None:
                    claimed, existing = await self.config.replay_store.claim_on_conn(
                        tx._conn,
                        self.config.recipient_did,
                        verified["request_id"],
                        sender_did=verified["sender_did"],
                        received_at=now,
                        request_digest=retry_binding,
                        response_json=response_json,
                    )
                    if not claimed:
                        return self._recover_cached_response(
                            existing,
                            expected_sender_did=verified["sender_did"],
                            expected_request_digest=retry_binding,
                        )
                await self.config.events._ingest_transaction(
                    tx, event, evidence=(evidence,), evidence_ids=evidence_ids, method="bilateral"
                )
        elif self.config.replay_store is not None:
            claimed, existing = await self.config.replay_store.claim_or_get(
                self.config.recipient_did,
                verified["request_id"],
                sender_did=verified["sender_did"],
                received_at=now,
                request_digest=retry_binding,
                response_json=response_json,
            )
            if not claimed:
                return self._recover_cached_response(
                    existing,
                    expected_sender_did=verified["sender_did"],
                    expected_request_digest=retry_binding,
                )
        if self.config.seen_request_ids is not None:
            self.config.seen_request_ids.add(verified["request_id"])

        return response
