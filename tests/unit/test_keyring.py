"""Key rotation lifecycle and environment parsing without disclosing key material."""

import hashlib

import pytest

from src.storage import keyring as module
from src.storage.pilot_cipher import RecordCipher


@pytest.fixture(autouse=True)
def environment(monkeypatch):
    for name in list(module.os.environ):
        if name.startswith("PII_KEY_") or name in (
            "PII_MASTER_KEY",
            "PII_MASTER_KEY_VERSION",
            "PII_MASTER_KEY_ACTIVATED_AT",
            "PII_ROTATED_KEYS",
        ):
            monkeypatch.delenv(name)
    monkeypatch.setattr(module.time, "time", lambda: 10_000_000)


def version(name="current", key=b"a" * 32, *, age=0, retired=False):
    return module.KeyVersion(name, key, 10_000_000 - age, retired)


def test_metadata_expiry_and_key_identifier_never_include_material():
    key = version(age=86400 * 90 + 1)
    assert key.is_active and key.is_expired
    assert version(age=86400 * 90).is_expired is False
    assert key.to_dict() == {
        "version_id": "current",
        "activated_at": key.activated_at,
        "expires_at": key.activated_at + module.DEFAULT_KEY_TTL_SECONDS,
        "retired": False,
        "is_expired": True,
    }
    assert "key_bytes" not in key.to_dict()
    assert module.derive_key_id(key.key_bytes) == "key_" + hashlib.sha256(key.key_bytes).hexdigest()[:16]


def test_key_version_explicit_expires_at_and_future_activated_at():
    now = 10_000_000

    # Explicit expires_at overrides the 90-day default: boundary at expires_at vs expires_at + 1.
    at_boundary = module.KeyVersion("custom", b"a" * 32, now - 100, expires_at=now)
    assert at_boundary.expires_at == now
    assert at_boundary.is_expired is False

    past_boundary = module.KeyVersion("custom-expired", b"a" * 32, now - 100, expires_at=now - 1)
    assert past_boundary.is_expired is True

    # Future activated_at (clock skew or pre-staged rotation) is never treated as expired.
    future = module.KeyVersion("future", b"a" * 32, now + 3600)
    assert future.expires_at == now + 3600 + module.DEFAULT_KEY_TTL_SECONDS
    assert future.is_expired is False
    assert future.to_dict()["expires_at"] == future.expires_at

    # Zero-length TTL (expires_at == activated_at) is valid and not expired while now <= expires_at.
    instant = module.KeyVersion("instant", b"a" * 32, now, expires_at=now)
    assert instant.is_expired is False

    # expires_at earlier than activated_at is rejected.
    with pytest.raises(ValueError, match="expires_at"):
        module.KeyVersion("invalid", b"a" * 32, now, expires_at=now - 1)


def test_rotation_retirement_and_expired_cleanup_preserve_current_key():
    current, old, expired = version(), version("old", b"b" * 32), version("expired", b"c" * 32, age=86400 * 91)
    ring = module.KeyRing(current, [old, expired])
    assert ring.active_versions == [current, old]
    assert ring.all_versions == [current, old, expired]
    assert ring.get_key("missing") is None
    assert ring.get_key("old") is old
    assert ring.retire_version("missing") is False
    assert ring.retire_version("expired") is False
    assert ring.retire_version("old") is True
    assert ring.retire_version("old") is False
    assert ring.cleanup_expired() == 0
    retired = version("retired", b"d" * 32, age=86400 * 91, retired=True)
    ring.add_version(retired)
    assert ring.active_key is current
    assert ring.cleanup_expired() == 1
    assert ring.get_key("retired") is None
    replacement = version("replacement", b"e" * 32)
    ring.add_version(replacement)
    assert ring.active_key is replacement
    assert ring.retire_version("current") is True
    assert ring.active_versions == [replacement]


def test_rotation_retains_decryption_of_existing_encrypted_records():
    old = version("old")
    ring = module.KeyRing(old)
    encrypted = RecordCipher(ring).seal("tenant", "credential", "record", 1, {"synthetic": "payload"})
    ring.add_version(version("new", b"b" * 32))
    assert ring.retire_version("old") is True
    cipher = RecordCipher(ring)
    assert cipher.open("tenant", "credential", "record", {**encrypted, "revision": 1}) == {"synthetic": "payload"}
    assert cipher.seal("tenant", "credential", "record", 2, {})["key_id"] != encrypted["key_id"]


def test_active_version_cannot_be_retired_without_a_replacement():
    current = version()
    ring = module.KeyRing(current)
    assert ring.retire_version("current") is False
    assert current.is_active


def test_duplicate_version_ids_cannot_discard_retained_keys():
    current = version()
    conflicting = version(key=b"b" * 32)
    with pytest.raises(ValueError, match="Duplicate"):
        module.KeyRing(current, [conflicting])
    ring = module.KeyRing(current)
    with pytest.raises(ValueError, match="Duplicate"):
        ring.add_version(conflicting)
    assert ring.active_key is current
    assert ring.get_key("current") is current


@pytest.mark.parametrize(
    "value,expected", [("ab" * 32, bytes.fromhex("ab" * 32)), ("z" * 64, b"z" * 64), ("é" * 16, ("é" * 16).encode())]
)
def test_current_key_accepts_documented_hex_and_utf8_forms(monkeypatch, value, expected):
    monkeypatch.setenv("PII_MASTER_KEY", value)
    assert module.load_keyring().active_key.key_bytes == expected


@pytest.mark.parametrize("value", [None, "short"])
def test_missing_and_short_current_keys_fail(monkeypatch, value):
    if value is not None:
        monkeypatch.setenv("PII_MASTER_KEY", value)
    with pytest.raises(RuntimeError):
        module.load_keyring()


def test_rotated_key_forms_and_whitespace_entries(monkeypatch):
    monkeypatch.setenv("PII_MASTER_KEY", "ab" * 32)
    monkeypatch.setenv("PII_ROTATED_KEYS", "hex, , utf8, long")
    monkeypatch.setenv("PII_KEY_hex", "cd" * 32)
    monkeypatch.setenv("PII_KEY_utf8", "x" * 32)
    monkeypatch.setenv("PII_KEY_long", "z" * 64)
    ring = module.load_keyring()
    assert ring.get_key("hex").key_bytes == bytes.fromhex("cd" * 32)
    assert ring.get_key("utf8").key_bytes == b"x" * 32
    assert ring.get_key("long").key_bytes == b"z" * 64


def test_listed_rotated_key_without_material_fails_startup(monkeypatch):
    # Records sealed under a missing version would otherwise fail only when read.
    monkeypatch.setenv("PII_MASTER_KEY", "ab" * 32)
    monkeypatch.setenv("PII_ROTATED_KEYS", "hex, missing")
    monkeypatch.setenv("PII_KEY_hex", "cd" * 32)
    with pytest.raises(ValueError, match="PII_KEY_missing is not set") as error:
        module.load_keyring()
    assert "cd" * 32 not in str(error.value)


def test_versioned_active_key_allows_rotating_v1_and_decrypts_prior_records(monkeypatch):
    monkeypatch.setenv("PII_MASTER_KEY", "11" * 32)
    initial_ring = module.load_keyring()
    assert initial_ring.active_key.version_id == "v1"
    encrypted = RecordCipher(initial_ring).seal("tenant", "credential", "record", 1, {"synthetic": "payload"})

    # Rotating to v2 while retaining v1 in PII_ROTATED_KEYS succeeds and decrypts v1 records.
    monkeypatch.setenv("PII_MASTER_KEY", "22" * 32)
    monkeypatch.setenv("PII_MASTER_KEY_VERSION", "v2")
    monkeypatch.setenv("PII_ROTATED_KEYS", "v1")
    monkeypatch.setenv("PII_KEY_v1", "11" * 32)
    rotated_ring = module.load_keyring()
    assert rotated_ring.active_key.version_id == "v2"
    assert rotated_ring.active_key.key_bytes == bytes.fromhex("22" * 32)
    assert rotated_ring.get_key("v1").key_bytes == bytes.fromhex("11" * 32)
    rotated_cipher = RecordCipher(rotated_ring)
    assert rotated_cipher.open("tenant", "credential", "record", {**encrypted, "revision": 1}) == {
        "synthetic": "payload"
    }
    assert rotated_cipher.seal("tenant", "credential", "record", 2, {})["key_id"] != encrypted["key_id"]

    # Default v1 active key with v1 also in PII_ROTATED_KEYS still raises Duplicate.
    monkeypatch.delenv("PII_MASTER_KEY_VERSION")
    with pytest.raises(ValueError, match="Duplicate"):
        module.load_keyring()


@pytest.mark.parametrize("weak_key", ["short", "ab" * 15, "é" * 15])
def test_weak_rotated_keys_fail_closed_without_disclosing_material(monkeypatch, weak_key):
    monkeypatch.setenv("PII_MASTER_KEY", "ab" * 32)
    monkeypatch.setenv("PII_ROTATED_KEYS", "v1")
    monkeypatch.setenv("PII_KEY_v1", weak_key)
    with pytest.raises(RuntimeError, match="PII_KEY_v1") as exc_info:
        module.load_keyring()
    assert weak_key not in str(exc_info.value)


def test_explicit_activated_at_preserves_key_ttls_across_restarts(monkeypatch):
    now = 10_000_000
    old_ts = now - 86400 * 91
    active_ts = now - 86400 * 10
    monkeypatch.setenv("PII_MASTER_KEY", "22" * 32)
    monkeypatch.setenv("PII_MASTER_KEY_VERSION", "v2")
    monkeypatch.setenv("PII_MASTER_KEY_ACTIVATED_AT", str(active_ts))
    monkeypatch.setenv("PII_ROTATED_KEYS", "v1,v0")
    monkeypatch.setenv("PII_KEY_v1", "11" * 32)
    monkeypatch.setenv("PII_KEY_v1_ACTIVATED_AT", str(old_ts))
    monkeypatch.setenv("PII_KEY_v0", "00" * 32)
    monkeypatch.setenv("PII_KEY_v0_ACTIVATED_AT", "0")

    ring = module.load_keyring()
    assert ring.active_key.activated_at == active_ts
    assert ring.active_key.expires_at == active_ts + module.DEFAULT_KEY_TTL_SECONDS
    assert ring.active_key.is_expired is False

    v1 = ring.get_key("v1")
    assert v1.activated_at == old_ts
    assert v1.expires_at == old_ts + module.DEFAULT_KEY_TTL_SECONDS
    assert v1.is_expired is True

    v0 = ring.get_key("v0")
    assert v0.activated_at == 0
    assert v0.is_expired is True


@pytest.mark.parametrize("env_name", ["PII_MASTER_KEY_ACTIVATED_AT", "PII_KEY_v1_ACTIVATED_AT"])
@pytest.mark.parametrize("bad_value", ["-1", "+10", "1.5", "abc", "²"])
def test_invalid_activated_at_timestamps_fail_closed(monkeypatch, env_name, bad_value):
    monkeypatch.setenv("PII_MASTER_KEY", "22" * 32)
    monkeypatch.setenv("PII_MASTER_KEY_VERSION", "v2")
    monkeypatch.setenv("PII_ROTATED_KEYS", "v1")
    monkeypatch.setenv("PII_KEY_v1", "11" * 32)
    monkeypatch.setenv(env_name, bad_value)
    with pytest.raises(RuntimeError, match=env_name):
        module.load_keyring()
