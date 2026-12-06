"""Signed networked HTTP TRP-v3 bilateral protocol for pilot-transfer-v3 evidence."""

from __future__ import annotations

import hashlib
from types import MappingProxyType
from typing import Literal
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import Field, model_validator

from src.protocol.bridges.pilot_bilateral import PROFILE as LOCAL_BILATERAL_PROFILE
from src.protocol.bridges.pilot_bilateral import REQUEST_FIELDS, validate_bilateral_authorization_signals
from src.protocol.canonical import canonical_bytes, record_digest
from src.protocol.decision_attestation import DecisionTrustStore, SignedDecision
from src.protocol.discovery_profile import parse_target
from src.protocol.information_approval import InformationTrustStore, SignedInformationApproval
from src.protocol.transfer import Epoch, Hex32, Record, Transfer, VerificationContext
from src.protocol.transfer_information import validate_transfer_information
from src.sar.pilot_envelope import RecipientTrustStore, open_pilot_envelope

TRP_PILOT_PROFILE = "clearproof-trp-pilot-v3"
TRP_VERSION = "3.1.0"
BilateralOutcome = Literal["accepted", "rejected", "information-requested", "pending", "timeout"]


class BilateralProtocolError(ValueError):
    """Bilateral message authentication, binding, or decryption failed."""


def bilateral_key_id(public_key: bytes) -> str:
    return hashlib.sha256(b"clearproof/bilateral-peer-key/v1\0" + public_key).hexdigest()


def _validate_endpoint(url: str) -> str:
    parts = urlsplit(url)
    loopback = parts.hostname in ("localhost", "127.0.0.1", "::1")
    if (
        not parts.hostname
        or parts.username
        or parts.password
        or parts.query
        or parts.fragment
        or (parts.scheme != "https" and not (parts.scheme == "http" and loopback))
    ):
        raise ValueError("Bilateral endpoint must be credential-free HTTPS (or loopback HTTP for local testing)")
    return url


class BilateralPeerAuthority(Record):
    """Operator-pinned Ed25519 verification key and endpoint for one counterparty VASP."""

    peer_did: str = Field(max_length=512)
    public_key: Hex32
    endpoint: str = Field(min_length=8, max_length=1024)
    not_before: Epoch
    not_after: Epoch
    compromised_at: Epoch | None = None

    @model_validator(mode="after")
    def valid_peer(self):
        if parse_target(self.peer_did).did != self.peer_did or self.not_before >= self.not_after:
            raise ValueError("Invalid bilateral peer authority")
        _validate_endpoint(self.endpoint)
        return self

    @property
    def key_id(self) -> str:
        return bilateral_key_id(bytes.fromhex(self.public_key))


class BilateralPeerTrustStore:
    """Authenticates signed TRP-v3 bilateral requests and responses against pinned peers."""

    def __init__(self, peers: list[BilateralPeerAuthority]):
        if type(peers) is not list or not 1 <= len(peers) <= 256:
            raise ValueError("Configure 1–256 bilateral peer authorities")
        validated = tuple(BilateralPeerAuthority.model_validate(p) for p in peers)
        if len({p.key_id for p in validated}) != len(validated):
            raise ValueError("Duplicate bilateral peer key IDs")
        self._by_key = MappingProxyType({p.key_id: p for p in validated})

    def lookup_peer(self, peer_did: str, *, now: int) -> BilateralPeerAuthority:
        if type(now) is not int or now < 0:
            raise BilateralProtocolError("Invalid peer lookup clock")
        matches = [
            peer
            for peer in self._by_key.values()
            if peer.peer_did == peer_did
            and peer.not_before <= now < peer.not_after
            and (peer.compromised_at is None or now < peer.compromised_at)
        ]
        if len(matches) != 1:
            raise BilateralProtocolError("No unique active bilateral peer authority for DID")
        return matches[0]

    def _verify_signed(
        self,
        *,
        key_id: str,
        expected_did: str,
        timestamp: int,
        signing_bytes: bytes,
        signature_hex: str,
        now: int,
        max_clock_skew_seconds: int = 0,
    ) -> BilateralPeerAuthority:
        peer = self._by_key.get(key_id)
        if (
            peer is None
            or type(now) is not int
            or now < 0
            or type(max_clock_skew_seconds) is not int
            or not 0 <= max_clock_skew_seconds <= 300
            or peer.peer_did != expected_did
            or not peer.not_before <= timestamp <= now + max_clock_skew_seconds
            or not timestamp < peer.not_after
            or not now < peer.not_after
            or (peer.compromised_at is not None and (peer.compromised_at <= now or peer.compromised_at <= timestamp))
        ):
            raise BilateralProtocolError("Bilateral signer is outside active peer authority")
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(peer.public_key)).verify(
                bytes.fromhex(signature_hex), signing_bytes
            )
        except InvalidSignature:
            raise BilateralProtocolError("Bilateral Ed25519 signature verification failed") from None
        return peer

    def verify_request(
        self, request: SignedBilateralRequest, *, now: int, max_clock_skew_seconds: int = 0
    ) -> BilateralPeerAuthority:
        request = SignedBilateralRequest.model_validate(request)
        if request.request_id != record_digest("clearproof/trp-pilot-payload/v3", request.payload):
            raise BilateralProtocolError("Bilateral request_id does not match payload digest")
        return self._verify_signed(
            key_id=request.key_id,
            expected_did=request.sender_did,
            timestamp=request.sent_at,
            signing_bytes=request.signing_bytes(),
            signature_hex=request.signature,
            now=now,
            max_clock_skew_seconds=max_clock_skew_seconds,
        )

    def verify_response(
        self,
        response: SignedBilateralResponse,
        *,
        expected_request_id: str,
        expected_receipt_id: str,
        expected_responder_did: str,
        now: int,
        max_clock_skew_seconds: int = 0,
    ) -> BilateralPeerAuthority:
        response = SignedBilateralResponse.model_validate(response)
        if (
            response.request_id != expected_request_id
            or response.receipt_id != expected_receipt_id
            or response.responder_did != expected_responder_did
        ):
            raise BilateralProtocolError("Bilateral response scope mismatch")
        return self._verify_signed(
            key_id=response.key_id,
            expected_did=response.responder_did,
            timestamp=response.responded_at,
            signing_bytes=response.signing_bytes(),
            signature_hex=response.signature,
            now=now,
            max_clock_skew_seconds=max_clock_skew_seconds,
        )


class SignedBilateralRequest(Record):
    schema_version: Literal["clearproof-trp-pilot-request-v3"] = "clearproof-trp-pilot-request-v3"
    profile: Literal["clearproof-trp-pilot-v3"] = TRP_PILOT_PROFILE
    trp_version: Literal["3.1.0"] = TRP_VERSION
    request_id: Hex32
    sender_did: str = Field(max_length=512)
    recipient_did: str = Field(max_length=512)
    sent_at: Epoch
    key_id: Hex32
    payload: dict
    signature: str = Field(pattern=r"^[0-9a-f]{128}$", min_length=128, max_length=128)

    @model_validator(mode="after")
    def valid_dids(self):
        if (
            parse_target(self.sender_did).did != self.sender_did
            or parse_target(self.recipient_did).did != self.recipient_did
        ):
            raise ValueError("Bilateral request requires canonical sender and recipient DIDs")
        canonical_bytes(self.payload)
        return self

    def signing_bytes(self) -> bytes:
        body = self.model_dump(mode="json", exclude={"signature"})
        return b"clearproof/trp-pilot-request/v3\0" + canonical_bytes(body)


class SignedBilateralResponse(Record):
    schema_version: Literal["clearproof-trp-pilot-response-v3"] = "clearproof-trp-pilot-response-v3"
    profile: Literal["clearproof-trp-pilot-v3"] = TRP_PILOT_PROFILE
    trp_version: Literal["3.1.0"] = TRP_VERSION
    request_id: Hex32
    receipt_id: Hex32
    responder_did: str = Field(max_length=512)
    sender_did: str = Field(max_length=512)
    responded_at: Epoch
    key_id: Hex32
    outcome: BilateralOutcome
    reason: str = Field(min_length=1, max_length=256)
    signature: str = Field(pattern=r"^[0-9a-f]{128}$", min_length=128, max_length=128)

    @model_validator(mode="after")
    def valid_dids(self):
        if (
            parse_target(self.responder_did).did != self.responder_did
            or parse_target(self.sender_did).did != self.sender_did
        ):
            raise ValueError("Bilateral response requires canonical DIDs")
        return self

    def signing_bytes(self) -> bytes:
        body = self.model_dump(mode="json", exclude={"signature"})
        return b"clearproof/trp-pilot-response/v3\0" + canonical_bytes(body)


def build_trp_pilot_payload(record: dict, receipt: dict) -> dict:
    """Build minimized wire payload for TRP-v3 bilateral delivery of a pilot-transfer-v3 authorization."""
    payload = {
        "profile": TRP_PILOT_PROFILE,
        "ivms101_profile": "clearproof-transfer-information-v1",
        "receipt_id": receipt["receipt_id"],
        "receipt": {k: v for k, v in receipt.items() if k != "receipt_id"},
        "authorization_request": {key: record[key] for key in REQUEST_FIELDS},
        "envelope": record["recipient_envelope"],
        "decision": record["decision_attestation"],
        "information_approval": record["information_approval"],
    }
    canonical_bytes(payload)
    return payload


def sign_bilateral_request(
    payload: dict,
    *,
    sender_did: str,
    recipient_did: str,
    sent_at: int,
    signing_key: Ed25519PrivateKey,
) -> SignedBilateralRequest:
    canonical_bytes(payload)
    key_id = bilateral_key_id(signing_key.public_key().public_bytes_raw())
    request_id = record_digest("clearproof/trp-pilot-payload/v3", payload)
    unsigned = {
        "schema_version": "clearproof-trp-pilot-request-v3",
        "profile": TRP_PILOT_PROFILE,
        "trp_version": TRP_VERSION,
        "request_id": request_id,
        "sender_did": sender_did,
        "recipient_did": recipient_did,
        "sent_at": sent_at,
        "key_id": key_id,
        "payload": payload,
    }
    sig = signing_key.sign(b"clearproof/trp-pilot-request/v3\0" + canonical_bytes(unsigned)).hex()
    return SignedBilateralRequest(**unsigned, signature=sig)


def sign_bilateral_response(
    *,
    request_id: str,
    receipt_id: str,
    responder_did: str,
    sender_did: str,
    responded_at: int,
    outcome: BilateralOutcome,
    reason: str,
    signing_key: Ed25519PrivateKey,
) -> SignedBilateralResponse:
    key_id = bilateral_key_id(signing_key.public_key().public_bytes_raw())
    unsigned = {
        "schema_version": "clearproof-trp-pilot-response-v3",
        "profile": TRP_PILOT_PROFILE,
        "trp_version": TRP_VERSION,
        "request_id": request_id,
        "receipt_id": receipt_id,
        "responder_did": responder_did,
        "sender_did": sender_did,
        "responded_at": responded_at,
        "key_id": key_id,
        "outcome": outcome,
        "reason": reason,
    }
    sig = signing_key.sign(b"clearproof/trp-pilot-response/v3\0" + canonical_bytes(unsigned)).hex()
    return SignedBilateralResponse(**unsigned, signature=sig)


def verify_and_open_bilateral_request(
    request: SignedBilateralRequest,
    *,
    peer_trust: BilateralPeerTrustStore,
    transfer: Transfer,
    context: VerificationContext,
    decision_trust: DecisionTrustStore,
    information_trust: InformationTrustStore,
    recipient_trust: RecipientTrustStore,
    private_keys: dict[str, bytes],
    expected_recipient_did: str,
    now: int,
    max_clock_skew_seconds: int = 0,
) -> dict:
    """Authenticate sender, decision, HPKE v2 envelope, transfer info, and info approval.

    Returns non-PII verification metadata (including SHA-256 of decrypted bytes)
    so raw PII never leaves the receiver boundary.
    """
    request = SignedBilateralRequest.model_validate(request)
    if request.recipient_did != expected_recipient_did:
        raise BilateralProtocolError("Bilateral request recipient DID mismatch")
    peer_trust.verify_request(request, now=now, max_clock_skew_seconds=max_clock_skew_seconds)
    payload = request.payload
    expected_keys = {
        "profile",
        "ivms101_profile",
        "receipt_id",
        "receipt",
        "authorization_request",
        "envelope",
        "decision",
        "information_approval",
    }
    if (
        type(payload) is not dict
        or set(payload) != expected_keys
        or payload["profile"] not in (TRP_PILOT_PROFILE, LOCAL_BILATERAL_PROFILE)
        or payload["ivms101_profile"] != "clearproof-transfer-information-v1"
    ):
        raise BilateralProtocolError("Unsupported bilateral payload profile or fields")

    receipt = payload["receipt"]
    authorization = payload["authorization_request"]
    if (
        type(receipt) is not dict
        or type(authorization) is not dict
        or set(authorization) != set(REQUEST_FIELDS)
        or payload["receipt_id"] != record_digest("clearproof/local-authorization/v1", receipt)
        or receipt.get("tenant_id") != transfer.tenant_id
        or receipt.get("transfer_digest") != transfer.digest
        or receipt.get("context_digest") != context.digest
        or receipt.get("proof_profile") != "pilot-transfer-v3"
        or receipt.get("execution") != "not-requested"
        or type(receipt.get("authorized_at")) is not int
        or type(receipt.get("expires_at")) is not int
        or not receipt["authorized_at"] <= now + max_clock_skew_seconds
        or not receipt["authorized_at"] < receipt["expires_at"]
        or not now < receipt["expires_at"]
    ):
        raise BilateralProtocolError("Bilateral authorization receipt is invalid or expired")

    try:
        validate_bilateral_authorization_signals(authorization["signals"], receipt=receipt, context=context)
        decision_trust.verify(
            SignedDecision.model_validate(payload["decision"]),
            receipt,
            context,
            verified_at=now,
            max_clock_skew_seconds=max_clock_skew_seconds,
        )
        envelope_digest = record_digest("clearproof/pilot-envelope/v1", payload["envelope"])
        if (
            receipt["envelope_digest"] != envelope_digest
            or record_digest("clearproof/authorized-proof/v1", {**authorization, "envelope_digest": envelope_digest})
            != receipt["proof_id"]
            or authorization["transfer_digest"] != transfer.digest
            or authorization["context_digest"] != context.digest
            or authorization["recipient_key_id"] != receipt["recipient_key_id"]
        ):
            raise BilateralProtocolError("Bilateral envelope binding mismatch")

        authority = recipient_trust.select(receipt["recipient_key_id"], transfer, context, now=now)
        private = private_keys.get(authority.key_id)
        if private is None:
            raise BilateralProtocolError("Authorized recipient decryption key is unavailable")
        binding = {
            "tenant_id": transfer.tenant_id,
            "transfer_digest": transfer.digest,
            "context_digest": context.digest,
            "proof_digest": authorization["proof_digest"],
            "recipient_did": authority.recipient_did,
            "recipient_key_id": authority.key_id,
            "sealed_at": receipt["authorized_at"],
        }
        plaintext = open_pilot_envelope(payload["envelope"], private, expected_binding=binding)
        validate_transfer_information(plaintext, transfer, context)
        approval = SignedInformationApproval.model_validate(payload["information_approval"])
        sig_digest = hashlib.sha256(bytes.fromhex(approval.signature)).hexdigest()
        if (
            sig_digest != authorization["information_signature_digest"]
            or sig_digest != receipt["information_signature_digest"]
        ):
            raise BilateralProtocolError("Bilateral information approval digest mismatch")
        information_trust.verify(
            approval,
            plaintext,
            transfer,
            context,
            credential_id=authorization["credential_id"],
            now=now,
            max_clock_skew_seconds=max_clock_skew_seconds,
        )
    except BilateralProtocolError:
        raise
    except (ValueError, TypeError, KeyError, RecursionError):
        raise BilateralProtocolError("Bilateral evidence validation failed") from None

    return {
        "request_id": request.request_id,
        "receipt_id": payload["receipt_id"],
        "sender_did": request.sender_did,
        "recipient_did": request.recipient_did,
        "recipient_key_id": authority.key_id,
        "envelope_digest": envelope_digest,
        "plaintext_sha256": hashlib.sha256(plaintext).hexdigest(),
        "proof_digest": authorization["proof_digest"],
        "transfer_digest": transfer.digest,
        "context_digest": context.digest,
    }
