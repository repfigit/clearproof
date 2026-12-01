"""Pluggable KMS/HSM KeyProvider abstraction and per-record DEK envelope encryption."""

from __future__ import annotations

import base64
import json
import os
from typing import Any, Literal, Protocol, runtime_checkable

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pydantic import Field

from src.protocol.canonical import canonical_bytes
from src.protocol.transfer import OpaqueId, Record
from src.storage.keyring import KeyRing


class KeyProviderError(RuntimeError):
    """KMS/HSM key wrapping, unwrapping, or signing operation failed."""


class WrappedDek(Record):
    provider_id: OpaqueId
    kek_version: str = Field(min_length=1, max_length=64)
    nonce_b64: str = Field(min_length=16, max_length=32)
    ciphertext_b64: str = Field(min_length=32, max_length=512)


class EnvelopeRecord(Record):
    schema_version: Literal["clearproof-envelope-record-v1"] = "clearproof-envelope-record-v1"
    wrapped_dek: WrappedDek
    data_nonce_b64: str = Field(min_length=16, max_length=32)
    data_ciphertext_b64: str = Field(min_length=24, max_length=131072)


@runtime_checkable
class KeyProvider(Protocol):
    """Contract for local keyrings, cloud KMS (AWS/GCP/Azure), or PKCS#11 HSM backends."""

    @property
    def provider_id(self) -> str: ...

    @property
    def active_key_id(self) -> str: ...

    def wrap_dek(self, plaintext_dek: bytes, *, aad: bytes) -> WrappedDek: ...

    def unwrap_dek(self, wrapped: WrappedDek, *, aad: bytes) -> bytes: ...

    def sign_bytes(self, key_id: str, payload: bytes) -> bytes: ...

    def public_key_bytes(self, key_id: str) -> bytes: ...


class LocalKeyringProvider:
    """Reference KeyProvider using Clearproof's KeyRing for DEK wrapping and Ed25519 keys for signing."""

    def __init__(
        self,
        keyring: KeyRing,
        *,
        provider_id: str = "local-keyring",
        signing_keys: dict[str, Ed25519PrivateKey] | None = None,
    ):
        self._keyring = keyring
        self._provider_id = provider_id
        self._signing_keys = dict(signing_keys or {})

    @property
    def provider_id(self) -> str:
        return self._provider_id

    @property
    def active_key_id(self) -> str:
        return self._keyring.active_key.version_id

    def _derive_kek(self, key_bytes: bytes, version_id: str) -> bytes:
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"clearproof/kms-local-kek/v1",
            info=version_id.encode("utf-8"),
        )
        return hkdf.derive(key_bytes)

    def wrap_dek(self, plaintext_dek: bytes, *, aad: bytes) -> WrappedDek:
        if type(plaintext_dek) is not bytes or len(plaintext_dek) != 32:
            raise KeyProviderError("DEK must be exactly 32 bytes")
        current = self._keyring.active_key
        kek = self._derive_kek(current.key_bytes, current.version_id)
        nonce = os.urandom(12)
        ct = AESGCM(kek).encrypt(nonce, plaintext_dek, aad)
        return WrappedDek(
            provider_id=self._provider_id,
            kek_version=current.version_id,
            nonce_b64=base64.b64encode(nonce).decode("ascii"),
            ciphertext_b64=base64.b64encode(ct).decode("ascii"),
        )

    def unwrap_dek(self, wrapped: WrappedDek, *, aad: bytes) -> bytes:
        wrapped = WrappedDek.model_validate(wrapped)
        if wrapped.provider_id != self._provider_id:
            raise KeyProviderError("Wrapped DEK belongs to a different KeyProvider")
        version = next((v for v in self._keyring.all_versions if v.version_id == wrapped.kek_version), None)
        if version is None:
            raise KeyProviderError("Unknown KEK version")
        kek = self._derive_kek(version.key_bytes, version.version_id)
        try:
            nonce = base64.b64decode(wrapped.nonce_b64, validate=True)
            ct = base64.b64decode(wrapped.ciphertext_b64, validate=True)
            dek = AESGCM(kek).decrypt(nonce, ct, aad)
        except (ValueError, InvalidTag):
            raise KeyProviderError("Failed to unwrap DEK") from None
        if len(dek) != 32:
            raise KeyProviderError("Unwrapped DEK has invalid length")
        return dek

    def sign_bytes(self, key_id: str, payload: bytes) -> bytes:
        key = self._signing_keys.get(key_id)
        if key is None:
            raise KeyProviderError("Signing key is unavailable")
        return key.sign(payload)

    def public_key_bytes(self, key_id: str) -> bytes:
        key = self._signing_keys.get(key_id)
        if key is None:
            raise KeyProviderError("Signing key is unavailable")
        return key.public_key().public_bytes_raw()


class EnvelopeCipher:
    """Per-record random-DEK envelope encryption backed by any pluggable KeyProvider."""

    def __init__(self, provider: KeyProvider):
        if not isinstance(provider, KeyProvider):
            raise TypeError("Expected a KeyProvider implementation")
        self._provider = provider

    def seal(self, value: dict[str, Any], *, aad: bytes) -> EnvelopeRecord:
        plaintext = canonical_bytes(value)
        dek = os.urandom(32)
        wrapped = self._provider.wrap_dek(dek, aad=aad)
        nonce = os.urandom(12)
        ciphertext = AESGCM(dek).encrypt(nonce, plaintext, aad)
        return EnvelopeRecord(
            wrapped_dek=wrapped,
            data_nonce_b64=base64.b64encode(nonce).decode("ascii"),
            data_ciphertext_b64=base64.b64encode(ciphertext).decode("ascii"),
        )

    def open(self, record: EnvelopeRecord, *, aad: bytes) -> dict[str, Any]:
        record = EnvelopeRecord.model_validate(record)
        dek = self._provider.unwrap_dek(record.wrapped_dek, aad=aad)
        try:
            nonce = base64.b64decode(record.data_nonce_b64, validate=True)
            ct = base64.b64decode(record.data_ciphertext_b64, validate=True)
            plaintext = AESGCM(dek).decrypt(nonce, ct, aad)
            parsed = json.loads(plaintext.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, InvalidTag):
            raise KeyProviderError("Envelope decryption or integrity check failed") from None
        if type(parsed) is not dict:
            raise KeyProviderError("Decrypted envelope must be a JSON object")
        return parsed

    def rewrap(self, record: EnvelopeRecord, *, aad: bytes) -> EnvelopeRecord:
        """Rotate KEK wrapping under the provider's active key without re-encrypting payload bytes."""
        record = EnvelopeRecord.model_validate(record)
        dek = self._provider.unwrap_dek(record.wrapped_dek, aad=aad)
        new_wrapped = self._provider.wrap_dek(dek, aad=aad)
        return EnvelopeRecord(
            wrapped_dek=new_wrapped,
            data_nonce_b64=record.data_nonce_b64,
            data_ciphertext_b64=record.data_ciphertext_b64,
        )
