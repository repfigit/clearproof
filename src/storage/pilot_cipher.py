"""Authenticated encryption for private tenant records, separate from recipient HPKE."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
from collections.abc import Callable
from contextlib import suppress
from types import MappingProxyType
from typing import ParamSpec, TypeVar

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from src.protocol.canonical import canonical_bytes
from src.storage.key_provider import KeyProvider, KeyProviderError, KeyProviderUnavailableError, WrappedDek
from src.storage.keyring import KeyRing

_P = ParamSpec("_P")
_T = TypeVar("_T")
_KMS_MAGIC = b"CPK1"


def _nonce_bound_tag(key: bytes, nonce: bytes, plaintext: bytes) -> str:
    """Content tag bound to the record's random nonce.

    A plaintext-only HMAC under a per-tenant key is deterministic, so equal records would
    carry equal tags and a database reader could see which records are identical.
    """
    return hmac.new(key, b"clearproof-content-tag-v2" + nonce + plaintext, hashlib.sha256).hexdigest()


class RecordIntegrityError(Exception):
    """Missing key, malformed ciphertext or authenticated metadata mismatch."""


class RecordCipher:
    def __init__(self, keyring: KeyRing, *, key_provider: KeyProvider | None = None):
        keys = {}
        for version in keyring.all_versions:
            key = bytes(version.key_bytes)
            if len(key) < 32:
                raise ValueError("Storage encryption keys require at least 32 bytes")
            keys[self.key_id(key)] = key
        self._active = self.key_id(bytes(keyring.active_key.key_bytes))
        if self._active not in keys:
            raise ValueError("Active storage key is unavailable")
        if key_provider is not None and not isinstance(key_provider, KeyProvider):
            raise TypeError("Expected a KeyProvider implementation")
        self._keys = MappingProxyType(keys)
        self._key_provider = key_provider
        self._kms_slots = asyncio.Semaphore(8)

    async def run(self, operation: Callable[_P, _T], /, *args: _P.args, **kwargs: _P.kwargs) -> _T:
        """Run only synchronous cipher work here. Keep transactions on the calling loop."""
        if self._key_provider is None:
            return operation(*args, **kwargs)

        # Cancellation cannot interrupt a blocking provider. Keep its slot until
        # the worker exits and retrieve late exceptions even if the caller left.
        await self._kms_slots.acquire()
        task = asyncio.create_task(asyncio.to_thread(operation, *args, **kwargs))

        def finished(done: asyncio.Task) -> None:
            self._kms_slots.release()
            with suppress(asyncio.CancelledError):
                done.exception()

        task.add_done_callback(finished)
        return await asyncio.shield(task)

    async def aopen(self, tenant: str, kind: str, record_id: str, row: dict) -> dict:
        return await self.run(self.open, tenant, kind, record_id, row)

    async def aseal(self, tenant: str, kind: str, record_id: str, revision: int, value: dict) -> dict:
        return await self.run(self.seal, tenant, kind, record_id, revision, value)

    @staticmethod
    def key_id(key: bytes) -> str:
        return hashlib.sha256(b"clearproof/store-key-id/v1\0" + key).hexdigest()

    @staticmethod
    def kms_key_id(provider_id: str, kek_version: str) -> str:
        return hashlib.sha256(
            f"clearproof/kms-store-key-id/v1\0{provider_id}:{kek_version}".encode("utf-8")
        ).hexdigest()

    @staticmethod
    def _derive_from_raw(key: bytes, tenant: str, purpose: str) -> bytes:
        return HKDF(
            algorithm=hashes.SHA256(), length=32, salt=b"clearproof/store/v1", info=canonical_bytes([tenant, purpose])
        ).derive(key)

    def _derive(self, key_id: str, tenant: str, purpose: str) -> bytes:
        key = self._keys.get(key_id)
        if key is None:
            raise RecordIntegrityError("Storage decryption key is unavailable")
        return self._derive_from_raw(key, tenant, purpose)

    @staticmethod
    def _aad(tenant: str, kind: str, record_id: str, revision: int, key_id: str, tag: str) -> bytes:
        return canonical_bytes(["clearproof-store-v1", tenant, kind, record_id, revision, key_id, tag])

    @staticmethod
    def _kms_wrap_aad(tenant: str, kind: str, record_id: str, revision: int) -> bytes:
        return canonical_bytes(["clearproof-kms-dek-v1", tenant, kind, record_id, revision])

    def seal(self, tenant: str, kind: str, record_id: str, revision: int, value: dict) -> dict:
        if type(value) is not dict:
            raise ValueError("Stored record must be an object")
        plaintext = canonical_bytes(value)
        nonce = os.urandom(12)
        if self._key_provider is not None:
            dek = os.urandom(32)
            wrap_aad = self._kms_wrap_aad(tenant, kind, record_id, revision)
            try:
                wrapped = self._key_provider.wrap_dek(dek, aad=wrap_aad)
            except KeyProviderError as exc:
                raise RecordIntegrityError("KMS DEK wrapping failed") from exc
            kid = self.kms_key_id(wrapped.provider_id, wrapped.kek_version)
            tag = hmac.new(self._derive_from_raw(dek, tenant, "content-tag"), plaintext, hashlib.sha256).hexdigest()
            aad = self._aad(tenant, kind, record_id, revision, kid, tag)
            enc_key = self._derive_from_raw(dek, tenant, "encryption")
            raw_ct = AESGCM(enc_key).encrypt(nonce, plaintext, aad)
            wrapped_bytes = canonical_bytes(wrapped.model_dump(mode="json"))
            ciphertext = _KMS_MAGIC + len(wrapped_bytes).to_bytes(2, "big") + wrapped_bytes + raw_ct
            return dict(key_id=kid, content_tag=tag, nonce=nonce, ciphertext=ciphertext)
        kid = self._active
        tag = _nonce_bound_tag(self._derive(kid, tenant, "content-tag"), nonce, plaintext)
        aad = self._aad(tenant, kind, record_id, revision, kid, tag)
        ciphertext = AESGCM(self._derive(kid, tenant, "encryption")).encrypt(nonce, plaintext, aad)
        return dict(key_id=kid, content_tag=tag, nonce=nonce, ciphertext=ciphertext)

    def _open_kms(self, tenant: str, kind: str, record_id: str, row: dict) -> bytes:
        if self._key_provider is None:
            raise RecordIntegrityError("KMS KeyProvider is required to open envelope-encrypted records")
        blob = bytes(row["ciphertext"])
        if len(blob) < len(_KMS_MAGIC) + 2:
            raise RecordIntegrityError("Malformed KMS envelope ciphertext")
        header_len = int.from_bytes(blob[4:6], "big")
        if header_len == 0 or len(blob) < 6 + header_len + 16:
            raise RecordIntegrityError("Malformed KMS envelope header length")
        wrapped = WrappedDek.model_validate_json(blob[6 : 6 + header_len])
        kid, tag = row["key_id"], row["content_tag"]
        if kid != self.kms_key_id(wrapped.provider_id, wrapped.kek_version):
            raise RecordIntegrityError("Stored KMS key_id does not match wrapped DEK metadata")
        wrap_aad = self._kms_wrap_aad(tenant, kind, record_id, row["revision"])
        dek = self._key_provider.unwrap_dek(wrapped, aad=wrap_aad)
        aad = self._aad(tenant, kind, record_id, row["revision"], kid, tag)
        plaintext = AESGCM(self._derive_from_raw(dek, tenant, "encryption")).decrypt(
            row["nonce"], blob[6 + header_len :], aad
        )
        expected = hmac.new(self._derive_from_raw(dek, tenant, "content-tag"), plaintext, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, tag):
            raise RecordIntegrityError("Stored record content authentication failed")
        return plaintext

    def open(self, tenant: str, kind: str, record_id: str, row: dict) -> dict:
        try:
            raw_ct = row["ciphertext"]
            if isinstance(raw_ct, (bytes, bytearray, memoryview)) and bytes(raw_ct).startswith(_KMS_MAGIC):
                plaintext = self._open_kms(tenant, kind, record_id, row)
            else:
                kid, tag = row["key_id"], row["content_tag"]
                aad = self._aad(tenant, kind, record_id, row["revision"], kid, tag)
                plaintext = AESGCM(self._derive(kid, tenant, "encryption")).decrypt(row["nonce"], raw_ct, aad)
                tag_key = self._derive(kid, tenant, "content-tag")
                expected = _nonce_bound_tag(tag_key, bytes(row["nonce"]), plaintext)
                if not hmac.compare_digest(expected, tag):
                    raise RecordIntegrityError("Stored record content authentication failed")
            value = json.loads(plaintext)
            if type(value) is not dict or canonical_bytes(value) != plaintext:
                raise RecordIntegrityError("Stored record is not canonical")
            return value
        except KeyProviderUnavailableError:
            raise
        except (InvalidTag, KeyProviderError, ValueError, TypeError, KeyError) as exc:
            raise RecordIntegrityError("Stored record authentication failed") from exc

    def rewrap(self, tenant: str, kind: str, record_id: str, row: dict) -> dict:
        """Re-seal an existing stored record under the active key or KMS KEK."""
        value = self.open(tenant, kind, record_id, row)
        return self.seal(tenant, kind, record_id, row["revision"], value)
