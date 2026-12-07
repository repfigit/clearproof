"""Pluggable KMS/HSM KeyProvider abstraction and per-record DEK envelope encryption."""

from __future__ import annotations

import base64
import contextvars
import json
import os
import re
import time
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import Any, Literal, Protocol, runtime_checkable

import httpx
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


class KeyProviderUnavailableError(KeyProviderError):
    """Transient KMS/Vault transport or availability failure; caller should retry without quarantining."""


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


_VAULT_SEGMENT = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_VAULT_CT_VERSION = re.compile(r"^vault:(v[0-9]+):[A-Za-z0-9+/=]+$")
_KMS_REQUEST_DEADLINE: contextvars.ContextVar[float | None] = contextvars.ContextVar(
    "_KMS_REQUEST_DEADLINE", default=None
)


@contextmanager
def kms_request_deadline(deadline_monotonic: float) -> Iterator[None]:
    """Enforce a shared monotonic deadline across multi-call KMS probes (e.g. readiness wrap+unwrap)."""
    token = _KMS_REQUEST_DEADLINE.set(float(deadline_monotonic))
    try:
        yield
    finally:
        _KMS_REQUEST_DEADLINE.reset(token)


class VaultTransitKeyProvider:
    """HashiCorp Vault Transit (or compatible HTTP KMS) KeyProvider over httpx."""

    def __init__(
        self,
        *,
        base_url: str,
        token: str,
        key_name: str,
        mount: str = "transit",
        namespace: str | None = None,
        provider_id: str = "vault-transit",
        timeout_seconds: float = 10.0,
        allow_insecure_http: bool = False,
        transport: httpx.BaseTransport | None = None,
    ):
        url = base_url.rstrip("/")
        if not (url.startswith("https://") or (allow_insecure_http and url.startswith("http://"))):
            raise KeyProviderError("Vault Transit base_url must use https:// unless allow_insecure_http=True")
        if not token or not _VAULT_SEGMENT.fullmatch(key_name) or not _VAULT_SEGMENT.fullmatch(mount):
            raise KeyProviderError("Invalid Vault Transit token, key_name, or mount")
        if timeout_seconds <= 0 or timeout_seconds > 60:
            raise KeyProviderError("Invalid Vault Transit timeout")
        self._base_url = url
        self._token = token
        self._key_name = key_name
        self._mount = mount
        self._namespace = namespace
        self._provider_id = provider_id
        self._timeout = timeout_seconds
        self._transport = transport

    @property
    def provider_id(self) -> str:
        return self._provider_id

    @property
    def active_key_id(self) -> str:
        return self._key_name

    def _headers(self) -> dict[str, str]:
        headers = {"X-Vault-Token": self._token, "Accept": "application/json"}
        if self._namespace:
            headers["X-Vault-Namespace"] = self._namespace
        return headers

    def _request(self, method: str, path: str, *, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        deadline = _KMS_REQUEST_DEADLINE.get()
        timeout = self._timeout
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise KeyProviderUnavailableError("Vault Transit request deadline exceeded")
            timeout = min(timeout, remaining)
        try:
            with httpx.Client(
                base_url=self._base_url,
                headers=self._headers(),
                timeout=timeout,
                follow_redirects=False,
                transport=self._transport,
            ) as client:
                resp = client.request(method, path, json=payload)
        except httpx.HTTPError as exc:
            raise KeyProviderUnavailableError("Vault Transit request failed") from exc
        if resp.status_code == 429 or resp.status_code >= 500:
            raise KeyProviderUnavailableError(f"Vault Transit unavailable (HTTP {resp.status_code})")
        if resp.status_code != 200:
            raise KeyProviderError(f"Vault Transit returned HTTP {resp.status_code}")
        try:
            body = resp.json()
        except ValueError:
            raise KeyProviderError("Vault Transit returned invalid JSON") from None
        data = body.get("data") if isinstance(body, dict) else None
        if not isinstance(data, dict):
            raise KeyProviderError("Vault Transit response missing data object")
        return data

    def wrap_dek(self, plaintext_dek: bytes, *, aad: bytes) -> WrappedDek:
        if type(plaintext_dek) is not bytes or len(plaintext_dek) != 32:
            raise KeyProviderError("DEK must be exactly 32 bytes")
        data = self._request(
            "POST",
            f"/v1/{self._mount}/encrypt/{self._key_name}",
            payload={
                "plaintext": base64.b64encode(plaintext_dek).decode("ascii"),
                "context": base64.b64encode(aad).decode("ascii"),
            },
        )
        ct = data.get("ciphertext")
        match = _VAULT_CT_VERSION.fullmatch(ct) if isinstance(ct, str) else None
        if match is None:
            raise KeyProviderError("Vault Transit encrypt response missing valid ciphertext")
        encoded_ct = base64.b64encode(ct.encode("ascii")).decode("ascii")
        return WrappedDek(
            provider_id=self._provider_id,
            kek_version=match.group(1),
            nonce_b64="dmF1bHQtdHJhbnNpdC12MQ==",
            ciphertext_b64=encoded_ct,
        )

    def unwrap_dek(self, wrapped: WrappedDek, *, aad: bytes) -> bytes:
        wrapped = WrappedDek.model_validate(wrapped)
        if wrapped.provider_id != self._provider_id:
            raise KeyProviderError("Wrapped DEK belongs to a different KeyProvider")
        try:
            vault_ct = base64.b64decode(wrapped.ciphertext_b64, validate=True).decode("ascii")
        except (ValueError, UnicodeDecodeError):
            raise KeyProviderError("Malformed Vault Transit wrapped ciphertext") from None
        data = self._request(
            "POST",
            f"/v1/{self._mount}/decrypt/{self._key_name}",
            payload={
                "ciphertext": vault_ct,
                "context": base64.b64encode(aad).decode("ascii"),
            },
        )
        pt_b64 = data.get("plaintext")
        if not isinstance(pt_b64, str):
            raise KeyProviderError("Vault Transit decrypt response missing plaintext")
        try:
            dek = base64.b64decode(pt_b64, validate=True)
        except ValueError:
            raise KeyProviderError("Vault Transit returned malformed plaintext base64") from None
        if len(dek) != 32:
            raise KeyProviderError("Unwrapped DEK has invalid length")
        return dek

    def sign_bytes(self, key_id: str, payload: bytes) -> bytes:
        if not _VAULT_SEGMENT.fullmatch(key_id):
            raise KeyProviderError("Invalid Vault signing key identifier")
        data = self._request(
            "POST",
            f"/v1/{self._mount}/sign/{key_id}",
            payload={"input": base64.b64encode(payload).decode("ascii")},
        )
        sig_field = data.get("signature")
        match = _VAULT_CT_VERSION.fullmatch(sig_field) if isinstance(sig_field, str) else None
        if match is None:
            raise KeyProviderError("Vault Transit sign response missing valid signature")
        raw_b64 = sig_field.split(":", 2)[2]
        return base64.b64decode(raw_b64, validate=True)

    def public_key_bytes(self, key_id: str) -> bytes:
        if not _VAULT_SEGMENT.fullmatch(key_id):
            raise KeyProviderError("Invalid Vault public key identifier")
        data = self._request("GET", f"/v1/{self._mount}/keys/{key_id}")
        latest = str(data.get("latest_version", ""))
        keys = data.get("keys")
        entry = keys.get(latest) if isinstance(keys, dict) else None
        pub_b64 = entry.get("public_key") if isinstance(entry, dict) else None
        if not isinstance(pub_b64, str):
            raise KeyProviderError("Vault Transit key metadata missing public_key")
        try:
            pub = base64.b64decode(pub_b64, validate=True)
        except ValueError:
            raise KeyProviderError("Vault Transit public_key is invalid base64") from None
        if len(pub) != 32:
            raise KeyProviderError("Vault Transit Ed25519 public key must be 32 bytes")
        return pub


def load_key_provider_from_env(
    keyring: KeyRing,
    env: Mapping[str, str] | None = None,
    *,
    transport: httpx.BaseTransport | None = None,
) -> KeyProvider | None:
    """Resolve optional KMS KeyProvider from CLEARPROOF_KMS_PROVIDER environment config."""
    source = os.environ if env is None else env
    mode = source.get("CLEARPROOF_KMS_PROVIDER", "").strip().lower()
    if not mode:
        return None
    if mode == "local":
        return LocalKeyringProvider(keyring)
    if mode == "vault-transit":
        return VaultTransitKeyProvider(
            base_url=source.get("CLEARPROOF_VAULT_ADDR", ""),
            token=source.get("CLEARPROOF_VAULT_TOKEN", ""),
            key_name=source.get("CLEARPROOF_VAULT_TRANSIT_KEY", ""),
            mount=source.get("CLEARPROOF_VAULT_TRANSIT_MOUNT", "transit"),
            namespace=source.get("CLEARPROOF_VAULT_NAMESPACE") or None,
            allow_insecure_http=source.get("CLEARPROOF_VAULT_ALLOW_INSECURE_HTTP") == "1",
            transport=transport,
        )
    raise KeyProviderError(f"Unsupported CLEARPROOF_KMS_PROVIDER: {mode}")
