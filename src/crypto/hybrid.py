"""Experimental signed hybrid HPKE for synthetic tests only. No production route imports this module."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa, mlkem, x25519
from pydantic import Field

from src.crypto.profiles import HYBRID
from src.protocol.canonical import canonical_bytes
from src.protocol.transfer import Hex32, OpaqueId, Record, Transfer, VerificationContext
from src.sar.pilot_envelope import MAX_PAYLOAD_BYTES

_SUITE = hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)
_PREFIX = HYBRID.encode("ascii") + b"\0"
_SIG_BYTES = 64 + 3309
OVERHEAD = len(_PREFIX) + hpke.KEM.MLKEM768_X25519.enc_length() + 16 + _SIG_BYTES


class Binding(Record):
    tenant_id: OpaqueId
    recipient_did: str = Field(min_length=1, max_length=512)
    transfer_digest: Hex32
    context_digest: Hex32
    proof_digest: Hex32

    @classmethod
    def from_transfer(cls, transfer: Transfer, context: VerificationContext, proof_digest: str) -> Binding:
        context.check_transfer(transfer)
        return cls(
            tenant_id=transfer.tenant_id,
            recipient_did=transfer.beneficiary.vasp_did,
            transfer_digest=transfer.digest,
            context_digest=context.digest,
            proof_digest=proof_digest,
        )


@dataclass(frozen=True, repr=False)
class Recipient:
    kem: mlkem.MLKEM768PrivateKey
    dh: x25519.X25519PrivateKey

    @classmethod
    def generate(cls) -> Recipient:
        return cls(mlkem.MLKEM768PrivateKey.generate(), x25519.X25519PrivateKey.generate())

    def public_bytes(self) -> bytes:
        return self.kem.public_key().public_bytes_raw() + self.dh.public_key().public_bytes_raw()


@dataclass(frozen=True, repr=False)
class Signer:
    ed: ed25519.Ed25519PrivateKey
    pq: mldsa.MLDSA65PrivateKey

    @classmethod
    def generate(cls) -> Signer:
        return cls(ed25519.Ed25519PrivateKey.generate(), mldsa.MLDSA65PrivateKey.generate())

    def public_bytes(self) -> bytes:
        return self.ed.public_key().public_bytes_raw() + self.pq.public_key().public_bytes_raw()


def _info(binding: Binding, recipient: bytes, signer: bytes) -> bytes:
    return canonical_bytes(
        {
            "profile": HYBRID,
            "binding": Binding.model_validate(binding).model_dump(mode="json"),
            "recipient": hashlib.sha384(recipient).hexdigest(),
            "signer": hashlib.sha384(signer).hexdigest(),
        }
    )


def _message(info: bytes, ciphertext: bytes) -> bytes:
    return _PREFIX + len(info).to_bytes(4, "big") + info + ciphertext


def seal(plaintext: bytes, *, recipient_public: bytes, signer: Signer, binding: Binding) -> bytes:
    """The caller pins the recipient key independently. Never negotiate from message fields."""
    if type(plaintext) is not bytes or not 1 <= len(plaintext) <= MAX_PAYLOAD_BYTES:
        raise ValueError("Invalid hybrid payload length")
    if type(recipient_public) is not bytes or len(recipient_public) != 1216:
        raise ValueError("Expected ML-KEM-768 and X25519 public keys")
    public = hpke.MLKEM768X25519PublicKey(
        mlkem.MLKEM768PublicKey.from_public_bytes(recipient_public[:1184]),
        x25519.X25519PublicKey.from_public_bytes(recipient_public[1184:]),
    )
    info = _info(binding, recipient_public, signer.public_bytes())
    ciphertext = _SUITE.encrypt(plaintext, public, info)
    message = _message(info, ciphertext)
    return _PREFIX + ciphertext + signer.ed.sign(message) + signer.pq.sign(message)


def unseal(packet: bytes, *, recipient: Recipient, signer_public: bytes, expected: Binding) -> bytes:
    """Require both signatures before opening. The expected context and signer come from local trust."""
    if (
        type(packet) is not bytes
        or not OVERHEAD < len(packet) <= OVERHEAD + MAX_PAYLOAD_BYTES
        or not packet.startswith(_PREFIX)
        or type(signer_public) is not bytes
        or len(signer_public) != 1984
    ):
        raise ValueError("Invalid hybrid envelope")
    ciphertext = packet[len(_PREFIX) : -_SIG_BYTES]
    info = _info(expected, recipient.public_bytes(), signer_public)
    message = _message(info, ciphertext)
    try:
        ed25519.Ed25519PublicKey.from_public_bytes(signer_public[:32]).verify(packet[-_SIG_BYTES:-3309], message)
        mldsa.MLDSA65PublicKey.from_public_bytes(signer_public[32:]).verify(packet[-3309:], message)
        private = hpke.MLKEM768X25519PrivateKey(recipient.kem, recipient.dh)
        return _SUITE.decrypt(ciphertext, private, info)
    except (InvalidSignature, InvalidTag, ValueError):
        raise ValueError("Invalid hybrid envelope") from None
