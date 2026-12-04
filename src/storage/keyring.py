"""
PII encryption key rotation support.

Manages a set of active and retired encryption keys with version IDs.
Only the latest key is used for encryption; all active keys are used for decryption.
Keys are stored as environment variables keyed by version ID.

Configuration:
  PII_MASTER_KEY              — Current active key (required)
  PII_MASTER_KEY_VERSION      — Version ID for PII_MASTER_KEY (optional, default 'v1')
  PII_MASTER_KEY_ACTIVATED_AT — Epoch timestamp for PII_MASTER_KEY (optional)
  PII_ROTATED_KEYS            — Comma-separated list of rotated key version IDs (optional)
  PII_KEY_<vid>               — Key material for each rotated version ID
  PII_KEY_<vid>_ACTIVATED_AT  — Epoch timestamp for each rotated version ID (optional)
"""

from __future__ import annotations

import hashlib
import logging
import os
import time
from typing import Optional

logger = logging.getLogger(__name__)


DEFAULT_KEY_TTL_SECONDS = 86400 * 90


class KeyVersion:
    version_id: str
    key_bytes: bytes
    activated_at: int
    expires_at: int
    retired: bool

    def __init__(
        self,
        version_id: str,
        key_bytes: bytes,
        activated_at: int,
        retired: bool = False,
        *,
        expires_at: Optional[int] = None,
    ) -> None:
        resolved_expires_at = activated_at + DEFAULT_KEY_TTL_SECONDS if expires_at is None else expires_at
        if resolved_expires_at < activated_at:
            raise ValueError("expires_at must be greater than or equal to activated_at")
        self.version_id = version_id
        self.key_bytes = key_bytes
        self.activated_at = activated_at
        self.expires_at = resolved_expires_at
        self.retired = retired

    @property
    def is_active(self) -> bool:
        return not self.retired

    @property
    def is_expired(self) -> bool:
        now = int(time.time())
        if now < self.activated_at:
            return False
        return now > self.expires_at

    def to_dict(self) -> dict:
        return {
            "version_id": self.version_id,
            "activated_at": self.activated_at,
            "expires_at": self.expires_at,
            "retired": self.retired,
            "is_expired": self.is_expired,
        }


class KeyRing:
    def __init__(self, active_key: KeyVersion, rotated_keys: Optional[list[KeyVersion]] = None) -> None:
        self._active = active_key
        self._versions: dict[str, KeyVersion] = {active_key.version_id: active_key}
        for k in rotated_keys or []:
            if k.version_id in self._versions:
                raise ValueError("Duplicate encryption key version")
            self._versions[k.version_id] = k

    @property
    def active_key(self) -> KeyVersion:
        return self._active

    @property
    def active_versions(self) -> list[KeyVersion]:
        return [v for v in self._versions.values() if v.is_active and not v.is_expired]

    @property
    def all_versions(self) -> list[KeyVersion]:
        return list(self._versions.values())

    def get_key(self, version_id: str) -> Optional[KeyVersion]:
        return self._versions.get(version_id)

    def add_version(self, key: KeyVersion) -> None:
        if key.version_id in self._versions:
            raise ValueError("Duplicate encryption key version")
        self._versions[key.version_id] = key
        if key.is_active:
            self._active = key

    def retire_version(self, version_id: str) -> bool:
        key = self._versions.get(version_id)
        if key and key is not self._active and not key.retired and not key.is_expired:
            key.retired = True
            return True
        return False

    def cleanup_expired(self) -> int:
        removed = 0
        for v in list(self._versions.values()):
            if v.is_expired and v.retired:
                del self._versions[v.version_id]
                removed += 1
        return removed


def _decode_key_material(raw_value: str, env_name: str) -> bytes:
    if len(raw_value) == 64:
        try:
            decoded = bytes.fromhex(raw_value)
        except ValueError:
            decoded = b""
        if len(decoded) == 32:
            return decoded
    utf8_bytes = raw_value.encode("utf-8")
    if len(utf8_bytes) >= 32:
        return utf8_bytes
    raise RuntimeError(
        f"{env_name} does not meet minimum entropy requirements. "
        "Provide either exactly 64 hex characters (32 bytes decoded) "
        "or a value that is at least 32 bytes when UTF-8 encoded."
    )


def _parse_activated_at(env_name: str, default: int) -> int:
    raw = os.environ.get(env_name)
    if raw is None or not raw.strip():
        return default
    stripped = raw.strip()
    if not stripped.isascii() or not stripped.isdigit():
        raise RuntimeError(f"{env_name} must be a non-negative integer epoch timestamp")
    return int(stripped)


def load_keyring() -> KeyRing:
    active_key_raw = os.environ.get("PII_MASTER_KEY", "")
    if not active_key_raw:
        raise RuntimeError("PII_MASTER_KEY environment variable is required")

    active_bytes = _decode_key_material(active_key_raw, "PII_MASTER_KEY")
    active_version = (os.environ.get("PII_MASTER_KEY_VERSION") or "").strip() or "v1"
    now = int(time.time())
    active_activated_at = _parse_activated_at("PII_MASTER_KEY_ACTIVATED_AT", now)

    active_key = KeyVersion(
        version_id=active_version,
        key_bytes=active_bytes,
        activated_at=active_activated_at,
    )

    rotated = []
    rotated_ids = os.environ.get("PII_ROTATED_KEYS", "")
    if rotated_ids:
        for vid in rotated_ids.split(","):
            vid = vid.strip()
            if not vid:
                continue
            key_var = f"PII_KEY_{vid}"
            key_raw = os.environ.get(key_var, "")
            if not key_raw:
                # Records sealed under this version would fail at read time with an
                # integrity error; refuse to start instead of degrading silently.
                raise ValueError(f"Rotated key {vid} is listed in PII_ROTATED_KEYS but {key_var} is not set")
            key_bytes = _decode_key_material(key_raw, key_var)
            activated_at = _parse_activated_at(f"PII_KEY_{vid}_ACTIVATED_AT", now)
            rotated.append(
                KeyVersion(
                    version_id=vid,
                    key_bytes=key_bytes,
                    activated_at=activated_at,
                )
            )

    return KeyRing(active_key, rotated if rotated else None)


def derive_key_id(key: bytes) -> str:
    return "key_" + hashlib.sha256(key).hexdigest()[:16]
