"""
TAIP-10 selective disclosure bridge — maps a compliance proof to a W3C
Verifiable Presentation containing ZK compliance proof credentials, with
optional Ed25519 presentation signing and verification.
"""

from __future__ import annotations

import copy
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from src.protocol.canonical import canonical_bytes
from src.protocol.compliance_proof import ComplianceProof

__all__ = ["TAIP10Bridge"]

_VP_SIGNING_DOMAIN = b"clearproof/taip10-vp/v1\0"


class TAIP10Bridge:
    """Builds, signs and verifies TAIP-10 Verifiable Presentations for ZK compliance proofs."""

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
    def verify_verifiable_presentation(
        cls,
        presentation: dict[str, Any],
        public_key: Ed25519PublicKey,
    ) -> bool:
        """Verify an Ed25519-signed TAIP-10 Verifiable Presentation."""
        proof = presentation.get("proof") if isinstance(presentation, dict) else None
        sig_hex = proof.get("proofValue") if isinstance(proof, dict) else None
        if not isinstance(sig_hex, str) or len(sig_hex) != 128:
            return False
        try:
            signature = bytes.fromhex(sig_hex)
            public_key.verify(signature, cls._signing_bytes(presentation))
            return True
        except (ValueError, TypeError, InvalidSignature):
            return False

    def build_verifiable_presentation(
        self,
        compliance_proof: ComplianceProof,
        originator_vasp_did: str,
        *,
        signing_key: Ed25519PrivateKey | None = None,
    ) -> dict[str, Any]:
        """Build a TAIP-10 Verifiable Presentation for a legacy 16-signal ComplianceProof."""
        issuance_date: str = datetime.fromtimestamp(compliance_proof.proof_generated_at, tz=timezone.utc).isoformat()
        expiration_date: str = datetime.fromtimestamp(compliance_proof.proof_expires_at, tz=timezone.utc).isoformat()

        verifiable_credential: dict[str, Any] = {
            "@context": [
                "https://www.w3.org/2018/credentials/v1",
                "https://tap.rsvp/taip-10/v1",
            ],
            "type": ["VerifiableCredential", "ZKComplianceProof"],
            "issuer": originator_vasp_did,
            "issuanceDate": issuance_date,
            "expirationDate": expiration_date,
            "credentialSubject": {
                "proof_id": compliance_proof.proof_id,
                "transfer_id": compliance_proof.transfer_id,
                "groth16_proof": compliance_proof.groth16_proof,
                "public_signals": compliance_proof.public_signals,
                "verification_key": compliance_proof.verification_key,
                "jurisdiction": compliance_proof.jurisdiction,
                "amount_tier": compliance_proof.amount_tier,
                # NOTE: sar_review_flag intentionally excluded from external VC
                # to comply with BSA § 5318(g)(2) anti-tipping-off provisions.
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

    def build_pilot_verifiable_presentation(
        self,
        receipt: dict[str, Any],
        authorization_request: dict[str, Any],
        originator_vasp_did: str,
        *,
        signing_key: Ed25519PrivateKey | None = None,
    ) -> dict[str, Any]:
        """Build a TAIP-10 Verifiable Presentation carrying non-PII pilot-transfer-v3 evidence."""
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
                "public_signals": list(authorization_request["signals"]),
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
