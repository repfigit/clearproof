"""Unified multi-protocol bilateral adapter connecting TRP-v3, TRISA gRPC, and TAIP-10 VP."""

from __future__ import annotations

from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from src.protocol.bridges.grpc_trisa_bridge import SecureEnvelopeBuilder, pb2
from src.protocol.bridges.taip10_bridge import TAIP10Bridge
from src.protocol.bridges.trp_pilot import (
    SignedBilateralRequest,
    SignedBilateralResponse,
    build_trp_pilot_payload,
    sign_bilateral_request,
)
from src.services.bilateral_transport import BilateralReceiverService


class UnifiedBilateralAdapter:
    """Bridges a single authorized pilot-transfer-v3 record across TRP-v3, TRISA gRPC, and TAIP-10 VP."""

    def __init__(self, *, taips: TAIP10Bridge | None = None):
        self._taip10 = taips or TAIP10Bridge()

    def build_signed_request(
        self,
        record: dict[str, Any],
        receipt: dict[str, Any],
        *,
        sender_did: str,
        recipient_did: str,
        sent_at: int,
        signing_key: Ed25519PrivateKey,
    ) -> SignedBilateralRequest:
        payload = build_trp_pilot_payload(record, receipt)
        return sign_bilateral_request(
            payload,
            sender_did=sender_did,
            recipient_did=recipient_did,
            sent_at=sent_at,
            signing_key=signing_key,
        )

    def seal_trisa_envelope(
        self,
        record: dict[str, Any],
        receipt: dict[str, Any],
        *,
        transfer_id: str,
        sender_did: str,
        recipient_did: str,
        sent_at: int,
        signing_key: Ed25519PrivateKey,
        beneficiary_public_key: rsa.RSAPublicKey,
    ) -> pb2.SecureEnvelope:
        """Wrap a signed pilot-transfer-v3 bilateral request inside a sealed TRISA SecureEnvelope."""
        signed_req = self.build_signed_request(
            record,
            receipt,
            sender_did=sender_did,
            recipient_did=recipient_did,
            sent_at=sent_at,
            signing_key=signing_key,
        )
        pub_der = beneficiary_public_key.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        builder = SecureEnvelopeBuilder(
            beneficiary_public_key=pub_der,
            originator_signing_key=signing_key.public_key().public_bytes_raw(),
        )
        return builder.build_pilot_envelope(transfer_id, signed_req.model_dump(mode="json"))

    async def receive_trisa_envelope(
        self,
        envelope: pb2.SecureEnvelope,
        *,
        beneficiary_private_key: rsa.RSAPrivateKey,
        receiver: BilateralReceiverService,
        now: int,
        source_sequence: int = 1,
    ) -> SignedBilateralResponse:
        """Unseal a TRISA SecureEnvelope and verify it through the shared BilateralReceiverService."""
        pub_der = beneficiary_private_key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        builder = SecureEnvelopeBuilder(beneficiary_public_key=pub_der, originator_signing_key=b"")
        bilateral_dict = builder.parse_pilot_payload(envelope, beneficiary_private_key)
        signed_req = SignedBilateralRequest.model_validate(bilateral_dict)
        return await receiver.receive(signed_req, now=now, source_sequence=source_sequence)

    def build_taip10_presentation(
        self,
        record: dict[str, Any],
        receipt: dict[str, Any],
        *,
        originator_vasp_did: str,
        signing_key: Ed25519PrivateKey,
    ) -> dict[str, Any]:
        """Emit an Ed25519-signed TAIP-10 Verifiable Presentation carrying non-PII pilot-transfer-v3 evidence."""
        payload = build_trp_pilot_payload(record, receipt)
        return self._taip10.build_pilot_verifiable_presentation(
            receipt=receipt,
            authorization_request=payload["authorization_request"],
            originator_vasp_did=originator_vasp_did,
            signing_key=signing_key,
        )

    def verify_taip10_presentation(
        self,
        presentation: dict[str, Any],
        *,
        public_key: Ed25519PublicKey,
        receipt: dict[str, Any] | None = None,
        context: Any = None,
        authorization_request: dict[str, Any] | None = None,
    ) -> bool:
        """Verify an Ed25519-signed TAIP-10 Verifiable Presentation and optional authorization bindings."""
        return self._taip10.verify_verifiable_presentation(
            presentation,
            public_key,
            receipt=receipt,
            context=context,
            authorization_request=authorization_request,
        )
