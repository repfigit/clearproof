"""
gRPC TRISA Bridge — implements the official TRISA gRPC protocol.

This module provides a real gRPC client for the TRISA Network protocol
using the official proto definitions from github.com/trisacrypto/trisa.

Key components:
- TRISAClient: gRPC client for TRISANetwork service
- TRISAServer: gRPC server servant for handling incoming TRISA transfers
- SecureEnvelopeBuilder: Helper for building wire-format SecureEnvelopes

Security defaults:
- Unsealed envelopes (``sealed=False``: no wrapped key, no HMAC) are rejected
  with a TRISA ``UNTRUSTED`` error unless ``allow_unsealed=True`` is passed
  explicitly (local testing only).
- ``TRISAServer`` never auto-accepts. Without a ``transfer_handler`` (or a
  subclass overriding ``handle_transfer``) every transfer is answered with a
  TRISA ``UNIMPLEMENTED`` error.

Inner payload: the PII fields come from :meth:`HybridPayload.pii_wire_fields`,
so HPKE v2 envelopes (``pii_envelope`` with ``enc``/``kid``) travel inside the
sealed payload bytes. The key is additive (``payload_version`` stays ``"1.0"``);
its absence is read as legacy v1. No protobuf change is needed.
"""

from __future__ import annotations

import hashlib
import hmac as hmac_module
import json
import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Any, AsyncIterator, Awaitable, Callable, Optional

import grpc
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hmac import HMAC

from src.protocol.compliance_proof import ComplianceProof
from src.protocol.hybrid_payload import HybridPayload

from . import trisa_api_pb2 as pb2
from . import trisa_api_pb2_grpc as pb2_grpc
from . import trisa_errors_pb2 as errors_pb2

__all__ = ["TRISAClient", "TRISAServer", "SecureEnvelopeBuilder", "TRISAError"]

_logger = logging.getLogger(__name__)


# TRISA envelope type for ZK Travel Rule payloads
_ZK_ENVELOPE_TYPE = "ZK_TRAVEL_RULE_V1"

# Default TRISA gRPC port
_DEFAULT_TRISA_PORT = 18000

TransferHandler = Callable[[dict[str, Any], "pb2.SecureEnvelope"], Awaitable["pb2.SecureEnvelope"]]
AddressConfirmationHandler = Callable[["pb2.Address"], Awaitable["pb2.AddressConfirmation"]]


class TRISAError(Exception):
    """Exception raised for TRISA protocol errors."""

    def __init__(self, code: int, message: str, retry: bool = True):
        self.code = code
        self.message = message
        self.retry = retry
        super().__init__(f"TRISA Error {code}: {message}")

    @classmethod
    def from_pb2(cls, error: errors_pb2.Error) -> "TRISAError":
        """Create TRISAError from a protobuf Error message."""
        return cls(
            code=error.code,
            message=error.message,
            retry=error.retry,
        )


class SecureEnvelopeBuilder:
    """
    Builds TRISA SecureEnvelope messages according to the official proto spec.

    The SecureEnvelope contains:
    - id: Transaction identifier
    - payload: Encrypted IVMS101 + ZK proof payload
    - encryption_key: RSA-wrapped AES-256 key
    - encryption_algorithm: "AES-256-GCM"
    - hmac: HMAC signature over encrypted payload
    - hmac_secret: RSA-wrapped HMAC key
    - hmac_algorithm: "HMAC-SHA256"
    - sealed: Whether key/secret are encrypted
    - timestamp: RFC-3339 timestamp
    - transfer_state: STARTED/PENDING/ACCEPTED/etc.
    """

    def __init__(
        self,
        beneficiary_public_key: bytes,
        originator_signing_key: bytes,
        *,
        public_key_signature: str | None = None,
    ):
        """
        Initialize the envelope builder.

        Args:
            beneficiary_public_key: DER-encoded RSA public key of beneficiary VASP
            originator_signing_key: DER-encoded RSA signing key of originator
            public_key_signature: Optional key signature / fingerprint override
                (defaults to SHA-256 hex digest of ``beneficiary_public_key``).
        """
        self.beneficiary_public_key = beneficiary_public_key
        self.originator_signing_key = originator_signing_key
        self.public_key_signature = (
            public_key_signature
            if public_key_signature is not None
            else hashlib.sha256(beneficiary_public_key).hexdigest()
        )

    def build_payload(
        self,
        compliance_proof: ComplianceProof,
        hybrid_payload: HybridPayload,
    ) -> bytes:
        """
        Build the inner payload containing ZK proof + encrypted PII.

        The payload is a JSON object containing:
        - zk_compliance_proof: ComplianceProof model dump
        - the PII wire fields from HybridPayload.pii_wire_fields():
          encrypted_pii, encryption_algorithm, pii_nonce (empty for HPKE v2),
          pii_associated_data, pii_envelope (HPKE v2 envelope or null for v1)
        - ivms101_version, payload_version: "1.0"

        Returns:
            JSON bytes of the inner payload
        """
        payload = {
            "zk_compliance_proof": compliance_proof.model_dump(mode="json"),
            **hybrid_payload.pii_wire_fields(),
            "ivms101_version": "101.2023",
            "payload_version": "1.0",
        }
        return json.dumps(payload, separators=(",", ":")).encode("utf-8")

    def compute_hmac(self, encrypted_payload: bytes, secret: bytes) -> bytes:
        """
        Compute HMAC-SHA256 over the encrypted payload.

        Args:
            encrypted_payload: The AES-encrypted payload bytes
            secret: The HMAC secret key

        Returns:
            32-byte HMAC signature
        """
        h = HMAC(secret, hashes.SHA256())
        h.update(encrypted_payload)
        return h.finalize()

    def build_pilot_payload(self, bilateral_payload: dict[str, Any]) -> bytes:
        """Build an inner TRISA payload carrying pilot-transfer-v3 evidence and HPKE v2 PII."""
        payload = {
            "proof_profile": "pilot-transfer-v3",
            "payload_version": "3.0",
            "ivms101_profile": "clearproof-transfer-information-v1",
            "pilot_bilateral": bilateral_payload,
        }
        return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")

    def _seal_inner_payload(
        self,
        transfer_id: str,
        inner_payload: bytes,
        transfer_state: int = pb2.STARTED,
    ) -> pb2.SecureEnvelope:
        # Generate ephemeral AES-256-GCM key
        aes_key = os.urandom(32)
        nonce = os.urandom(12)
        aesgcm = AESGCM(aes_key)
        encrypted_payload = aesgcm.encrypt(nonce, inner_payload, transfer_id.encode("utf-8"))

        # Generate HMAC secret
        hmac_secret = os.urandom(32)
        # HMAC over nonce || ciphertext (the full encrypted blob, matching TRISA spec)
        hmac_signature = self.compute_hmac(nonce + encrypted_payload, hmac_secret)

        # Wrap AES key with beneficiary public key (RSA-OAEP)
        pub_key = serialization.load_der_public_key(self.beneficiary_public_key)
        wrapped_key = pub_key.encrypt(
            aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

        # Wrap HMAC secret with beneficiary public key
        wrapped_hmac_secret = pub_key.encrypt(
            hmac_secret,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

        return pb2.SecureEnvelope(
            id=transfer_id,
            payload=nonce + encrypted_payload,  # nonce || ciphertext (proto3 default)
            encryption_key=wrapped_key,
            encryption_algorithm="AES-256-GCM",
            hmac=hmac_signature,
            hmac_secret=wrapped_hmac_secret,
            hmac_algorithm="HMAC-SHA256",
            sealed=True,
            timestamp=datetime.now(timezone.utc).isoformat(),
            transfer_state=transfer_state,
            public_key_signature=self.public_key_signature,
        )

    def build_envelope(
        self,
        transfer_id: str,
        compliance_proof: ComplianceProof,
        hybrid_payload: HybridPayload,
        transfer_state: int = pb2.STARTED,
    ) -> pb2.SecureEnvelope:
        """Build a wire-format TRISA SecureEnvelope for a legacy 16-signal ComplianceProof."""
        inner_payload = self.build_payload(compliance_proof, hybrid_payload)
        return self._seal_inner_payload(transfer_id, inner_payload, transfer_state=transfer_state)

    def build_pilot_envelope(
        self,
        transfer_id: str,
        bilateral_payload: dict[str, Any],
        transfer_state: int = pb2.STARTED,
    ) -> pb2.SecureEnvelope:
        """Build a wire-format TRISA SecureEnvelope carrying pilot-transfer-v3 evidence."""
        inner_payload = self.build_pilot_payload(bilateral_payload)
        return self._seal_inner_payload(transfer_id, inner_payload, transfer_state=transfer_state)

    def parse_envelope(
        self,
        envelope: pb2.SecureEnvelope,
        beneficiary_private_key: rsa.RSAPrivateKey,
        *,
        allow_unsealed: bool = False,
    ) -> dict[str, Any]:
        """
        Parse and decrypt a received TRISA SecureEnvelope.

        Args:
            envelope: The received SecureEnvelope protobuf
            beneficiary_private_key: RSA private key for decryption
            allow_unsealed: Accept ``sealed=False`` envelopes (plaintext, no HMAC).
                Off by default; enable only for local testing.

        Returns:
            Dict containing the decrypted payload data

        Raises:
            TRISAError: ``UNTRUSTED`` for an unsealed envelope when not allowed,
                ``INVALID_SIGNATURE`` on HMAC mismatch.
        """
        if not envelope.sealed and not allow_unsealed:
            raise TRISAError(
                errors_pb2.Error.UNTRUSTED,
                "Unsealed envelopes are not accepted",
                retry=False,
            )
        if envelope.sealed:
            # Unwrap AES key
            aes_key = beneficiary_private_key.decrypt(
                envelope.encryption_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )

            # Unwrap HMAC secret
            hmac_secret = beneficiary_private_key.decrypt(
                envelope.hmac_secret,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )

            # Verify HMAC — HMAC is over nonce || ciphertext (same as build_envelope)
            # Use constant-time comparison to prevent timing attacks
            computed_hmac = self.compute_hmac(envelope.payload, hmac_secret)
            if not hmac_module.compare_digest(computed_hmac, envelope.hmac):
                raise TRISAError(
                    errors_pb2.Error.INVALID_SIGNATURE,
                    "HMAC verification failed",
                    retry=False,
                )

            # Decrypt payload
            nonce = envelope.payload[:12]
            ciphertext = envelope.payload[12:]
            aesgcm = AESGCM(aes_key)
            inner_payload = aesgcm.decrypt(nonce, ciphertext, envelope.id.encode("utf-8"))
        else:
            inner_payload = envelope.payload

        return json.loads(inner_payload)

    def parse_hybrid_payload(
        self,
        envelope: pb2.SecureEnvelope,
        beneficiary_private_key: rsa.RSAPrivateKey,
        *,
        allow_unsealed: bool = False,
    ) -> HybridPayload:
        """
        Parse a received envelope back into a :class:`HybridPayload`.

        The PII stays encrypted; HPKE v2 envelopes round-trip so the beneficiary
        can open them with its X25519 key, and legacy v1 payloads still parse.
        """
        payload = self.parse_envelope(envelope, beneficiary_private_key, allow_unsealed=allow_unsealed)
        proof = ComplianceProof.model_validate(payload["zk_compliance_proof"])
        return HybridPayload.from_pii_wire_fields(proof, payload)

    def parse_pilot_payload(
        self,
        envelope: pb2.SecureEnvelope,
        beneficiary_private_key: rsa.RSAPrivateKey,
        *,
        allow_unsealed: bool = False,
    ) -> dict[str, Any]:
        """Decrypt and validate a pilot-transfer-v3 TRISA SecureEnvelope."""
        payload = self.parse_envelope(envelope, beneficiary_private_key, allow_unsealed=allow_unsealed)
        if (
            payload.get("payload_version") != "3.0"
            or payload.get("proof_profile") != "pilot-transfer-v3"
            or not isinstance(payload.get("pilot_bilateral"), dict)
        ):
            raise TRISAError(
                errors_pb2.Error.UNHANDLED_ALGORITHM,
                "Expected pilot-transfer-v3 TRISA payload",
                retry=False,
            )
        return payload["pilot_bilateral"]


class TRISAClient:
    """
    gRPC client for the TRISA Network service.

    Usage:
        async with TRISAClient("trisa.example.com:18000") as client:
            response = await client.transfer(envelope)
    """

    def __init__(
        self,
        target: str,
        credentials: Optional[grpc.ChannelCredentials] = None,
    ):
        """
        Initialize the TRISA gRPC client.

        Args:
            target: The TRISA node address (e.g., "trisa.example.com:18000")
            credentials: gRPC channel credentials. For TRISA compliance,
                         pass mTLS credentials via grpc.ssl_channel_credentials(
                             root_certificates=...,
                             private_key=...,
                             certificate_chain=...,
                         ). Falls back to server-only TLS if not provided.
        """
        self.target = target
        if credentials is None:
            _logger.warning(
                "No mTLS credentials provided — using server-only TLS. "
                "TRISA requires mTLS for production peer-to-peer exchanges."
            )
            credentials = grpc.ssl_channel_credentials()
        self.channel = grpc.aio.secure_channel(target, credentials)
        self.stub = pb2_grpc.TRISANetworkStub(self.channel)

    async def __aenter__(self) -> "TRISAClient":
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        await self.channel.close()

    async def transfer(
        self,
        envelope: pb2.SecureEnvelope,
        timeout: float = 30.0,
    ) -> pb2.SecureEnvelope:
        """
        Send a Transfer RPC to the beneficiary VASP.

        Args:
            envelope: The SecureEnvelope to send
            timeout: RPC timeout in seconds

        Returns:
            The beneficiary's response SecureEnvelope

        Raises:
            TRISAError: If the response contains a TRISA error
        """
        response = await self.stub.Transfer(envelope, timeout=timeout)

        if response.HasField("error") and response.error.code != 0:
            raise TRISAError.from_pb2(response.error)

        return response

    async def transfer_stream(
        self,
        envelopes: AsyncIterator[pb2.SecureEnvelope],
        timeout: float = 300.0,
    ) -> AsyncIterator[pb2.SecureEnvelope]:
        """
        Send a TransferStream RPC for high-throughput transfers.

        Args:
            envelopes: Async iterator of SecureEnvelopes
            timeout: RPC timeout in seconds

        Yields:
            Response envelopes from the beneficiary
        """
        async for response in self.stub.TransferStream(envelopes, timeout=timeout):
            if response.HasField("error") and response.error.code != 0:
                raise TRISAError.from_pb2(response.error)
            yield response

    async def confirm_address(
        self,
        address: str,
        network: str,
        confirmation_type: int = pb2.SIMPLE,
    ) -> pb2.AddressConfirmation:
        """
        Confirm control of a crypto wallet address.

        Args:
            address: The crypto wallet address
            network: The blockchain network (e.g., "ethereum")
            confirmation_type: Type of confirmation (SIMPLE/KEYTOKEN/ONCHAIN)

        Returns:
            AddressConfirmation response
        """
        addr = pb2.Address(
            confirmation=confirmation_type,
            crypto_address=address,
            network=network,
        )
        return await self.stub.ConfirmAddress(addr)

    async def key_exchange(
        self,
        signing_key: pb2.SigningKey,
    ) -> pb2.SigningKey:
        """
        Exchange signing keys with a counterparty.

        Args:
            signing_key: Local signing key metadata

        Returns:
            Counterparty's signing key
        """
        return await self.stub.KeyExchange(signing_key)


class TRISAServer(pb2_grpc.TRISANetworkServicer):
    """
    gRPC server servant for handling incoming TRISA transfers.

    Inherits from the generated TRISANetworkServicer so that any
    unimplemented RPCs return proper gRPC UNIMPLEMENTED status codes.

    Pass ``transfer_handler`` or inherit and override handle_transfer() to
    add transfer handling logic. With neither, transfers are refused with a
    TRISA ``UNIMPLEMENTED`` error; the servant never auto-accepts.
    """

    def __init__(
        self,
        private_key: rsa.RSAPrivateKey,
        public_key: bytes,
        signing_key_data: bytes,
        *,
        transfer_handler: TransferHandler | None = None,
        address_confirmation_handler: AddressConfirmationHandler | None = None,
        certificate_not_after: str | None = None,
        allow_unsealed: bool = False,
    ):
        """
        Initialize the TRISA server servant.

        Args:
            private_key: RSA private key for decryption
            public_key: DER-encoded public key for encryption
            signing_key_data: PEM-encoded signing key or certificate data
            transfer_handler: Async callable ``(payload, request) -> response``
                invoked for each decrypted transfer.
            address_confirmation_handler: Optional async callable handling
                ``ConfirmAddress`` RPCs.
            certificate_not_after: Optional RFC-3339 expiry string for
                ``KeyExchange`` responses (auto-extracted from X.509 PEM when
                available, otherwise defaults to +365 days).
            allow_unsealed: Accept ``sealed=False`` envelopes. Off by default;
                enable only for local testing.
        """
        self.private_key = private_key
        self.public_key = public_key
        self.signing_key_data = signing_key_data
        self.transfer_handler = transfer_handler
        self.address_confirmation_handler = address_confirmation_handler
        self.certificate_not_after = certificate_not_after or _extract_cert_not_after(signing_key_data)
        self.allow_unsealed = allow_unsealed
        self.envelope_builder = SecureEnvelopeBuilder(
            beneficiary_public_key=public_key,
            originator_signing_key=signing_key_data,
        )

    async def Transfer(
        self,
        request: pb2.SecureEnvelope,
        context: grpc.aio.ServicerContext,
    ) -> pb2.SecureEnvelope:
        """
        Handle an incoming Transfer RPC.

        Override this method to implement custom transfer handling.
        """
        try:
            # Parse and decrypt the incoming envelope
            payload = self.envelope_builder.parse_envelope(
                request, self.private_key, allow_unsealed=self.allow_unsealed
            )

            # Handle the transfer (implement custom logic in subclass)
            response_envelope = await self.handle_transfer(payload, request)

            return response_envelope

        except TRISAError as e:
            return pb2.SecureEnvelope(
                id=request.id,
                error=errors_pb2.Error(
                    code=e.code,
                    message=e.message,
                    retry=e.retry,
                ),
            )
        except Exception:
            # Exception text and request identifiers may contain decrypted or caller-supplied data.
            _logger.error("Unhandled error processing TRISA transfer")
            return pb2.SecureEnvelope(
                id=request.id,
                error=errors_pb2.Error(
                    code=errors_pb2.Error.INTERNAL_ERROR,
                    message="Internal server error",
                    retry=True,
                ),
            )

    async def TransferStream(
        self,
        request_iterator: AsyncIterator[pb2.SecureEnvelope],
        context: grpc.aio.ServicerContext,
    ) -> AsyncIterator[pb2.SecureEnvelope]:
        """
        Handle an incoming TransferStream RPC.

        Override handle_transfer() for custom logic.
        """
        async for request in request_iterator:
            yield await self.Transfer(request, context)

    async def ConfirmAddress(
        self,
        request: pb2.Address,
        context: grpc.aio.ServicerContext,
    ) -> pb2.AddressConfirmation:
        """Handle an incoming ConfirmAddress RPC."""
        if self.address_confirmation_handler is None:
            await context.abort(grpc.StatusCode.UNIMPLEMENTED, "Address confirmation is not implemented")
        return await self.address_confirmation_handler(request)

    async def KeyExchange(
        self,
        request: pb2.SigningKey,
        context: grpc.aio.ServicerContext,
    ) -> pb2.SigningKey:
        """Handle an incoming KeyExchange RPC."""
        now = datetime.now(timezone.utc)
        not_after = self.certificate_not_after or (now + timedelta(days=365)).isoformat()
        return pb2.SigningKey(
            version=1,
            signature_algorithm="RSA-SHA256",
            public_key_algorithm="RSA",
            data=self.public_key,
            not_before=now.isoformat(),
            not_after=not_after,
        )

    async def handle_transfer(
        self,
        payload: dict[str, Any],
        request: pb2.SecureEnvelope,
    ) -> pb2.SecureEnvelope:
        """
        Handle a decrypted TRISA transfer payload.

        Delegates to ``transfer_handler``; override in a subclass for custom logic.

        Args:
            payload: Decrypted payload dict
            request: Original SecureEnvelope

        Returns:
            Response SecureEnvelope

        Raises:
            TRISAError: ``UNIMPLEMENTED`` when no handler is configured, so a
                transfer is never accepted without compliance handling.
        """
        if self.transfer_handler is None:
            raise TRISAError(
                errors_pb2.Error.UNIMPLEMENTED,
                "No transfer handler configured",
                retry=False,
            )
        return await self.transfer_handler(payload, request)


def _extract_cert_not_after(cert_bytes: bytes) -> str:
    """Return RFC-3339 not_valid_after from a PEM X.509 certificate, or '' if not a cert."""
    try:
        cert = x509.load_pem_x509_certificate(cert_bytes)
        return cert.not_valid_after_utc.isoformat()
    except (ValueError, TypeError):
        return ""


async def create_trisa_server(
    private_key_path: str,
    certificate_path: str,
    port: int = _DEFAULT_TRISA_PORT,
    trusted_ca_path: str | None = None,
    require_mtls: bool = True,
    transfer_handler: TransferHandler | None = None,
    address_confirmation_handler: AddressConfirmationHandler | None = None,
) -> grpc.aio.server:
    """
    Create a gRPC server with TRISA service handler.

    Args:
        private_key_path: Path to RSA private key PEM file
        certificate_path: Path to TLS certificate PEM file
        port: Port to listen on
        trusted_ca_path: Path to trusted CA certificate(s) for mTLS client verification.
                         Required when require_mtls=True.
        require_mtls: Whether to require mTLS (default True, per TRISA spec).
        transfer_handler: Async ``(payload, request) -> response`` callable for
                          decrypted transfers. Without one, transfers are refused
                          with a TRISA UNIMPLEMENTED error. Unsealed envelopes are
                          always rejected by servers built here.

    Returns:
        Configured grpc.aio.Server
    """
    # Load keys
    with open(private_key_path, "rb") as f:
        private_key_pem = f.read()
        private_key = serialization.load_pem_private_key(private_key_pem, password=None)
        assert isinstance(private_key, rsa.RSAPrivateKey)

    with open(certificate_path, "rb") as f:
        cert_data = f.read()

    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    # Create servant
    servant = TRISAServer(
        private_key=private_key,
        public_key=public_key,
        signing_key_data=cert_data,
        transfer_handler=transfer_handler,
        address_confirmation_handler=address_confirmation_handler,
    )

    # Build TLS/mTLS server credentials
    if require_mtls:
        if trusted_ca_path is None:
            raise ValueError(
                "trusted_ca_path is required when require_mtls=True. "
                "TRISA mandates mTLS for all peer-to-peer exchanges."
            )
        with open(trusted_ca_path, "rb") as f:
            trusted_ca_data = f.read()
        server_credentials = grpc.ssl_server_credentials(
            [(private_key_pem, cert_data)],
            root_certificates=trusted_ca_data,
            require_client_auth=True,
        )
    else:
        _logger.warning("Starting TRISA server WITHOUT mTLS — only use for local testing")
        server_credentials = grpc.ssl_server_credentials(
            [(private_key_pem, cert_data)],
        )

    # Create server
    server = grpc.aio.server(
        options=[
            ("grpc.max_send_message_length", 4 * 1024 * 1024),
            ("grpc.max_receive_message_length", 4 * 1024 * 1024),
        ]
    )
    pb2_grpc.add_TRISANetworkServicer_to_server(servant, server)
    server.add_secure_port(f"[::]:{port}", server_credentials)

    return server
