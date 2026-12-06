"""
TAIP-10 selective disclosure bridge — maps an authorized pilot-transfer-v3
receipt to a W3C Verifiable Presentation carrying non-PII proof evidence, with
optional Ed25519 presentation signing and verification.

The legacy 16-signal ComplianceProof presentation was removed with the
retired legacy profile.
"""

from __future__ import annotations

import copy
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from src.protocol.bridges.pilot_bilateral import REQUEST_FIELDS, validate_bilateral_authorization_signals
from src.protocol.canonical import canonical_bytes, record_digest
from src.prover.generated_signals import (
    AUTHORIZATION_NULLIFIER_INDEX,
    EVALUATED_AT_INDEX,
    PROOF_EXPIRES_AT_INDEX,
    PROOF_LIFETIME_SECONDS,
)
from src.prover.pilot_verifier import public_signals

__all__ = ["TAIP10Bridge"]

_VP_SIGNING_DOMAIN = b"clearproof/taip10-vp/v1\0"


def _validate_taip10_subject_signals(
    subject: dict[str, Any],
    *,
    receipt: dict[str, Any] | None,
    context: Any,
    authorization_request: dict[str, Any] | None,
) -> bool:
    if subject.get("proof_profile") != "pilot-transfer-v3":
        return False
    raw_signals = subject.get("public_signals")
    try:
        signals = public_signals(raw_signals)
    except (ValueError, TypeError):
        return False
    evaluated_at = int(signals[EVALUATED_AT_INDEX])
    expires_at = int(signals[PROOF_EXPIRES_AT_INDEX])
    if signals[AUTHORIZATION_NULLIFIER_INDEX] == "0" or not evaluated_at < expires_at <= (
        evaluated_at + PROOF_LIFETIME_SECONDS
    ):
        return False
    if receipt is not None or context is not None or authorization_request is not None:
        if (
            not isinstance(receipt, dict)
            or context is None
            or not isinstance(authorization_request, dict)
            or not set(REQUEST_FIELDS).issubset(authorization_request)
        ):
            return False
        auth_fields = {field: authorization_request[field] for field in REQUEST_FIELDS}
        receipt_body = {k: v for k, v in receipt.items() if k != "receipt_id"}
        try:
            expected_receipt_id = record_digest("clearproof/local-authorization/v1", receipt_body)
            expected_proof_id = record_digest(
                "clearproof/authorized-proof/v1",
                {**auth_fields, "envelope_digest": receipt["envelope_digest"]},
            )
            validate_bilateral_authorization_signals(signals, receipt=receipt, context=context)
        except (ValueError, TypeError, KeyError, AttributeError):
            return False
        if (
            receipt.get("receipt_id") != expected_receipt_id
            or receipt.get("proof_id") != expected_proof_id
            or subject.get("receipt_id") != expected_receipt_id
            or subject.get("transfer_digest") != auth_fields["transfer_digest"]
            or subject.get("transfer_digest") != receipt.get("transfer_digest")
            or subject.get("context_digest") != auth_fields["context_digest"]
            or subject.get("context_digest") != context.digest
            or subject.get("proof_digest") != auth_fields["proof_digest"]
            or subject.get("recipient_key_id") != auth_fields["recipient_key_id"]
            or subject.get("recipient_key_id") != receipt.get("recipient_key_id")
            or list(signals) != list(auth_fields["signals"])
        ):
            return False
    return True


class TAIP10Bridge:
    """Builds, signs and verifies TAIP-10 Verifiable Presentations for pilot-transfer-v3 evidence."""

    @staticmethod
    def _signing_bytes(presentation: dict[str, Any]) -> bytes:
        unsigned = copy.deepcopy(presentation)
        proof = unsigned.get("proof")
        if not isinstance(proof, dict):
            raise ValueError("Verifiable presentation is missing proof block")
        proof.pop("proofValue", None)
        return _VP_SIGNING_DOMAIN + canonical_bytes(unsigned)

    @classmethod
    def sign_verifiable_presentation(
        cls,
        presentation: dict[str, Any],
        signing_key: Ed25519PrivateKey,
    ) -> dict[str, Any]:
        """Return a copy of ``presentation`` with ``proof.proofValue`` signed by ``signing_key``."""
        signed = copy.deepcopy(presentation)
        signature = signing_key.sign(cls._signing_bytes(signed)).hex()
        signed["proof"]["proofValue"] = signature
        return signed

    @classmethod
    def verify_verifiable_presentation_signature(
        cls,
        presentation: dict[str, Any],
        public_key: Ed25519PublicKey,
    ) -> bool:
        """Verify only the Ed25519 signature and signal shape of a TAIP-10 VP (not bound to a receipt)."""
        proof = presentation.get("proof") if isinstance(presentation, dict) else None
        sig_hex = proof.get("proofValue") if isinstance(proof, dict) else None
        if not isinstance(sig_hex, str) or len(sig_hex) != 128:
            return False
        credentials = presentation.get("verifiableCredential")
        if not isinstance(credentials, list) or len(credentials) != 1 or not isinstance(credentials[0], dict):
            return False
        subject = credentials[0].get("credentialSubject")
        if not isinstance(subject, dict) or not _validate_taip10_subject_signals(
            subject, receipt=None, context=None, authorization_request=None
        ):
            return False
        try:
            signature = bytes.fromhex(sig_hex)
            public_key.verify(signature, cls._signing_bytes(presentation))
            return True
        except (ValueError, TypeError, InvalidSignature):
            return False

    @classmethod
    def verify_verifiable_presentation(
        cls,
        presentation: dict[str, Any],
        public_key: Ed25519PublicKey,
        *,
        receipt: dict[str, Any],
        context: Any,
        authorization_request: dict[str, Any],
    ) -> bool:
        """Verify an Ed25519-signed TAIP-10 VP AND bind all signals and digests to a retained authorization."""
        if receipt is None or context is None or authorization_request is None:
            return False
        if not cls.verify_verifiable_presentation_signature(presentation, public_key):
            return False
        subject = presentation["verifiableCredential"][0]["credentialSubject"]
        return _validate_taip10_subject_signals(
            subject, receipt=receipt, context=context, authorization_request=authorization_request
        )

    def build_pilot_verifiable_presentation(
        self,
        receipt: dict[str, Any],
        authorization_request: dict[str, Any],
        originator_vasp_did: str,
        *,
        signing_key: Ed25519PrivateKey | None = None,
    ) -> dict[str, Any]:
        """Build a TAIP-10 Verifiable Presentation carrying non-PII pilot-transfer-v3 evidence."""
        validated_signals = public_signals(authorization_request["signals"])
        evaluated_at = int(validated_signals[EVALUATED_AT_INDEX])
        expires_at = int(validated_signals[PROOF_EXPIRES_AT_INDEX])
        if validated_signals[AUTHORIZATION_NULLIFIER_INDEX] == "0" or not evaluated_at < expires_at <= (
            evaluated_at + PROOF_LIFETIME_SECONDS
        ):
            raise ValueError("Invalid pilot-transfer-v3 public signals for TAIP-10 presentation")
        issuance_date = datetime.fromtimestamp(int(receipt["authorized_at"]), tz=timezone.utc).isoformat()
        expiration_date = datetime.fromtimestamp(int(receipt["expires_at"]), tz=timezone.utc).isoformat()
        verifiable_credential: dict[str, Any] = {
            "@context": [
                "https://www.w3.org/2018/credentials/v1",
                "https://tap.rsvp/taip-10/v1",
            ],
            "type": ["VerifiableCredential", "ZKComplianceProof", "ClearproofPilotTransferV3"],
            "issuer": originator_vasp_did,
            "issuanceDate": issuance_date,
            "expirationDate": expiration_date,
            "credentialSubject": {
                "proof_profile": "pilot-transfer-v3",
                "receipt_id": receipt["receipt_id"],
                "transfer_digest": authorization_request["transfer_digest"],
                "context_digest": authorization_request["context_digest"],
                "proof_digest": authorization_request["proof_digest"],
                "public_signals": list(validated_signals),
                "recipient_key_id": authorization_request["recipient_key_id"],
            },
        }
        presentation: dict[str, Any] = {
            "@context": [
                "https://www.w3.org/2018/credentials/v1",
                "https://tap.rsvp/taip-10/v1",
            ],
            "type": ["VerifiablePresentation", "TravelRuleCompliance"],
            "holder": originator_vasp_did,
            "verifiableCredential": [verifiable_credential],
            "proof": {
                "type": "Ed25519Signature2020",
                "created": issuance_date,
                "verificationMethod": f"{originator_vasp_did}#key-1",
                "proofPurpose": "authentication",
                "proofValue": "",
            },
        }
        if signing_key is not None:
            return self.sign_verifiable_presentation(presentation, signing_key)
        return presentation
