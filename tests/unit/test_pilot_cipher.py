"""Storage AEAD binds all routing metadata and authenticates each revision."""

import pytest

from src.storage.keyring import KeyRing, KeyVersion
from src.storage.pilot_cipher import RecordCipher, RecordIntegrityError


def make_cipher(key=b"a" * 32):
    return RecordCipher(KeyRing(KeyVersion("v1", key, 0)))


@pytest.mark.parametrize(
    "field", ["tenant", "kind", "record_id", "revision", "key_id", "content_tag", "nonce", "ciphertext"]
)
def test_authenticated_metadata_and_ciphertext(field):
    cipher = make_cipher()
    args = {"tenant": "tenant-a", "kind": "credential", "record_id": "record-1"}
    row = {**cipher.seal(**args, revision=1, value={"private": "synthetic"}), "revision": 1}
    if field in args:
        args[field] = "changed"
    elif field == "revision":
        row[field] = 2
    elif field in ("key_id", "content_tag"):
        row[field] = "0" * 64
    else:
        row[field] = bytes([row[field][0] ^ 1]) + row[field][1:]
    with pytest.raises(RecordIntegrityError):
        cipher.open(**args, row=row)


def test_random_nonce_tenant_tags_and_copied_key_material():
    key = KeyVersion("v1", b"a" * 32, 0)
    ring = KeyRing(key)
    cipher = RecordCipher(ring)
    first = cipher.seal("tenant-a", "credential", "record-1", 1, {"x": 1})
    second = cipher.seal("tenant-a", "credential", "record-1", 1, {"x": 1})
    other = cipher.seal("tenant-b", "credential", "record-1", 1, {"x": 1})
    assert first["nonce"] != second["nonce"] and first["ciphertext"] != second["ciphertext"]
    # Tags are nonce-bound: identical records must not be linkable through content_tag.
    assert len({first["content_tag"], second["content_tag"], other["content_tag"]}) == 3
    key.key_bytes = b"b" * 32
    assert cipher.open("tenant-a", "credential", "record-1", {**first, "revision": 1}) == {"x": 1}
    with pytest.raises(ValueError):
        make_cipher(b"short")


@pytest.mark.parametrize("value", [None, [], "synthetic", 1])
def test_seal_requires_record_object(value):
    with pytest.raises(ValueError, match="^Stored record must be an object$"):
        make_cipher().seal("tenant-a", "credential", "record-1", 1, value)


def test_cipher_requires_active_key_in_inventory():
    from types import SimpleNamespace

    ring = SimpleNamespace(all_versions=[KeyVersion("old", b"a" * 32, 0)], active_key=KeyVersion("new", b"b" * 32, 1))
    with pytest.raises(ValueError, match="^Active storage key is unavailable$"):
        RecordCipher(ring)


@pytest.mark.parametrize("raw", [b"[]", b'{ "x": 1 }', b'{"x":1,"x":1}', b'{"z":1,"a":2}'])
def test_authenticated_but_noncanonical_plaintext_rejects(raw):
    row, cipher = authenticated_row(raw)
    with pytest.raises(RecordIntegrityError, match="^Stored record is not canonical$"):
        cipher.open("tenant-a", "credential", "record-1", row)


def authenticated_row(plaintext, *, wrong_tag=False):
    """Craft an AEAD-valid synthetic row to reach post-decryption integrity checks."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from src.storage.pilot_cipher import _nonce_bound_tag

    cipher = make_cipher()
    kid = cipher.key_id(b"a" * 32)
    nonce = b"synthetic-iv" + b"!"
    tag = _nonce_bound_tag(cipher._derive(kid, "tenant-a", "content-tag"), nonce, plaintext)
    if wrong_tag:
        tag = "00" * 32
    aad = cipher._aad("tenant-a", "credential", "record-1", 1, kid, tag)
    ciphertext = AESGCM(cipher._derive(kid, "tenant-a", "encryption")).encrypt(nonce, plaintext, aad)
    return dict(key_id=kid, content_tag=tag, nonce=nonce, ciphertext=ciphertext, revision=1), cipher


def test_plaintext_only_content_tags_are_rejected():
    import hashlib
    import hmac

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    cipher = make_cipher()
    kid = cipher.key_id(b"a" * 32)
    plaintext, nonce = b'{"x":1}', b"synthetic-iv!"
    tag = hmac.new(cipher._derive(kid, "tenant-a", "content-tag"), plaintext, hashlib.sha256).hexdigest()
    aad = cipher._aad("tenant-a", "credential", "record-1", 1, kid, tag)
    ciphertext = AESGCM(cipher._derive(kid, "tenant-a", "encryption")).encrypt(nonce, plaintext, aad)
    row = dict(key_id=kid, content_tag=tag, nonce=nonce, ciphertext=ciphertext, revision=1)
    with pytest.raises(RecordIntegrityError, match="^Stored record content authentication failed$"):
        cipher.open("tenant-a", "credential", "record-1", row)


def test_content_tag_is_checked_even_for_authenticated_ciphertext():
    row, cipher = authenticated_row(b'{"x":1}', wrong_tag=True)
    with pytest.raises(RecordIntegrityError, match="^Stored record content authentication failed$"):
        cipher.open("tenant-a", "credential", "record-1", row)


@pytest.mark.parametrize("raw", [b"{", b"\xff"])
def test_authenticated_invalid_json_fails_with_bounded_error(raw):
    row, cipher = authenticated_row(raw)
    with pytest.raises(RecordIntegrityError, match="^Stored record authentication failed$"):
        cipher.open("tenant-a", "credential", "record-1", row)


async def test_provider_operations_leave_loop_free_and_keep_capacity_after_cancellation():
    import asyncio
    import threading

    from src.storage.key_provider import LocalKeyringProvider

    loop = asyncio.get_running_loop()
    loop_thread = threading.get_ident()
    entered = asyncio.Event()
    release = threading.Event()
    ring = KeyRing(KeyVersion("v1", b"a" * 32, 0))

    class BlockingProvider(LocalKeyringProvider):
        def wrap_dek(self, *args, **kwargs):
            assert threading.get_ident() != loop_thread
            loop.call_soon_threadsafe(entered.set)
            assert release.wait(5)
            return super().wrap_dek(*args, **kwargs)

        def unwrap_dek(self, *args, **kwargs):
            assert threading.get_ident() != loop_thread
            return super().unwrap_dek(*args, **kwargs)

    cipher = RecordCipher(ring, key_provider=BlockingProvider(ring))
    cipher._kms_slots = asyncio.Semaphore(1)
    args = ("tenant", "test", "record")
    task = asyncio.create_task(cipher.aseal(*args, 1, {"sample": 1}))
    try:
        await asyncio.wait_for(entered.wait(), 3)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert cipher._kms_slots.locked()
        retry = asyncio.create_task(cipher.aseal(*args, 1, {"sample": 2}))
        await asyncio.sleep(0)
        assert not retry.done()
    finally:
        release.set()
    row = await asyncio.wait_for(retry, 3)
    assert await cipher.aopen(*args, {**row, "revision": 1}) == {"sample": 2}
    with pytest.raises(RecordIntegrityError):
        await cipher.aopen(*args, {**row, "revision": 2})
    assert not cipher._kms_slots.locked()
