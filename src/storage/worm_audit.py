"""Tenant-scoped encrypted, hash-chained WORM audit ledger backed by PostgreSQL."""

from __future__ import annotations

import asyncio
import hashlib
from typing import Any, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from psycopg.rows import dict_row
from pydantic import Field

from src.auth.principal import Principal
from src.protocol.canonical import canonical_bytes, record_digest
from src.protocol.transfer import Epoch, Hex32, OpaqueId, Record
from src.storage.database import Database
from src.storage.pilot_cipher import RecordCipher

GENESIS_HASH = "0" * 64


def checkpoint_key_id(public_key: bytes) -> str:
    return hashlib.sha256(b"clearproof/worm-checkpoint-key/v1\0" + public_key).hexdigest()


def compute_worm_entry_hash(
    *,
    tenant_id: str,
    sequence: int,
    prev_hash: str,
    event_type: str,
    actor_id: str,
    transfer_ref: str,
    occurred_at: int,
    metadata: dict[str, Any],
) -> str:
    payload = {
        "tenant_id": tenant_id,
        "sequence": sequence,
        "prev_hash": prev_hash,
        "event_type": event_type,
        "actor_id": actor_id,
        "transfer_ref": transfer_ref,
        "occurred_at": occurred_at,
        "metadata": metadata,
    }
    return record_digest("clearproof/worm-audit-entry/v1", payload)


class WormAuditAppendRequest(Record):
    event_type: OpaqueId
    transfer_ref: str = Field(min_length=1, max_length=128)
    occurred_at: Epoch
    metadata: dict[str, Any] = Field(default_factory=dict)


class WormAuditCheckpoint(Record):
    schema_version: Literal["clearproof-worm-checkpoint-v1"] = "clearproof-worm-checkpoint-v1"
    tenant_id: OpaqueId
    from_sequence: int = Field(strict=True, ge=1, le=2**53 - 1)
    to_sequence: int = Field(strict=True, ge=1, le=2**53 - 1)
    entry_count: int = Field(strict=True, ge=1, le=2**53 - 1)
    head_hash: Hex32
    signed_at: Epoch
    key_id: Hex32
    signature: str = Field(pattern=r"^[0-9a-f]{128}$", min_length=128, max_length=128)

    def signing_bytes(self) -> bytes:
        body = self.model_dump(mode="json", exclude={"signature"})
        return b"clearproof/worm-checkpoint/v1\0" + canonical_bytes(body)


def sign_worm_checkpoint(
    *,
    tenant_id: str,
    from_sequence: int,
    to_sequence: int,
    entry_count: int,
    head_hash: str,
    signed_at: int,
    signing_key: Ed25519PrivateKey,
) -> WormAuditCheckpoint:
    key_id = checkpoint_key_id(signing_key.public_key().public_bytes_raw())
    unsigned = {
        "schema_version": "clearproof-worm-checkpoint-v1",
        "tenant_id": tenant_id,
        "from_sequence": from_sequence,
        "to_sequence": to_sequence,
        "entry_count": entry_count,
        "head_hash": head_hash,
        "signed_at": signed_at,
        "key_id": key_id,
    }
    sig = signing_key.sign(b"clearproof/worm-checkpoint/v1\0" + canonical_bytes(unsigned)).hex()
    return WormAuditCheckpoint(**unsigned, signature=sig)


def verify_worm_checkpoint(checkpoint: WormAuditCheckpoint, public_key: Ed25519PublicKey) -> bool:
    checkpoint = WormAuditCheckpoint.model_validate(checkpoint)
    if checkpoint.key_id != checkpoint_key_id(public_key.public_bytes_raw()):
        return False
    try:
        public_key.verify(bytes.fromhex(checkpoint.signature), checkpoint.signing_bytes())
        return True
    except InvalidSignature:
        return False


class WormAuditLedger:
    """Append-only, AEAD-encrypted, SHA-256 hash-chained audit ledger per tenant."""

    def __init__(self, db: Database, cipher: RecordCipher, principal: Principal):
        self._db = db
        self._cipher = cipher
        self._principal = Principal.model_validate(principal)

    @property
    def tenant_id(self) -> str:
        return self._principal.tenant_id

    def _lock_key(self) -> int:
        return int.from_bytes(
            hashlib.sha256(("clearproof/worm-audit/" + self.tenant_id).encode()).digest()[:8],
            "big",
            signed=True,
        )

    async def append(self, request: WormAuditAppendRequest) -> dict[str, Any]:
        self._principal.require("events:ingest")
        self._principal.require("evidence:decrypt")
        request = WormAuditAppendRequest.model_validate(request)
        canonical_bytes(request.metadata)

        async with asyncio.timeout(30):
            async with self._db.connection() as conn:
                async with conn.transaction():
                    await conn.execute("SELECT pg_advisory_xact_lock(%s)", (self._lock_key(),))
                    async with conn.cursor(row_factory=dict_row) as cur:
                        await cur.execute(
                            "SELECT sequence, entry_hash FROM pilot_worm_audit "
                            "WHERE tenant_id = %s ORDER BY sequence DESC LIMIT 1",
                            (self.tenant_id,),
                        )
                        last = await cur.fetchone()
                    next_seq = 1 if last is None else int(last["sequence"]) + 1
                    prev_hash = GENESIS_HASH if last is None else str(last["entry_hash"])
                    entry_hash = compute_worm_entry_hash(
                        tenant_id=self.tenant_id,
                        sequence=next_seq,
                        prev_hash=prev_hash,
                        event_type=request.event_type,
                        actor_id=self._principal.actor_id,
                        transfer_ref=request.transfer_ref,
                        occurred_at=request.occurred_at,
                        metadata=request.metadata,
                    )
                    entry_id = record_digest(
                        "clearproof/worm-audit-id/v1",
                        {"tenant_id": self.tenant_id, "sequence": next_seq, "entry_hash": entry_hash},
                    )
                    record_body = {
                        "schema_version": "clearproof-worm-entry-v1",
                        "tenant_id": self.tenant_id,
                        "sequence": next_seq,
                        "entry_id": entry_id,
                        "prev_hash": prev_hash,
                        "entry_hash": entry_hash,
                        "event_type": request.event_type,
                        "actor_id": self._principal.actor_id,
                        "transfer_ref": request.transfer_ref,
                        "occurred_at": request.occurred_at,
                        "metadata": request.metadata,
                    }
                    sealed = self._cipher.seal(self.tenant_id, "worm-audit", entry_id, next_seq, record_body)
                    await conn.execute(
                        "INSERT INTO pilot_worm_audit "
                        "(tenant_id, sequence, entry_id, prev_hash, entry_hash, event_type, occurred_at, "
                        " key_id, content_tag, nonce, ciphertext) "
                        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                        (
                            self.tenant_id,
                            next_seq,
                            entry_id,
                            prev_hash,
                            entry_hash,
                            request.event_type,
                            request.occurred_at,
                            sealed["key_id"],
                            sealed["content_tag"],
                            sealed["nonce"],
                            sealed["ciphertext"],
                        ),
                    )
        return {
            "schema_version": "clearproof-worm-receipt-v1",
            "tenant_id": self.tenant_id,
            "sequence": next_seq,
            "entry_id": entry_id,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
            "event_type": request.event_type,
            "occurred_at": request.occurred_at,
        }

    async def list_entries(self, *, after_sequence: int = 0, limit: int = 1000) -> list[dict[str, Any]]:
        self._principal.require("evidence:read")
        self._principal.require("evidence:decrypt")
        if type(after_sequence) is not int or after_sequence < 0 or type(limit) is not int or not 1 <= limit <= 5000:
            raise ValueError("Invalid audit range parameters")
        async with self._db.connection() as conn:
            async with conn.cursor(row_factory=dict_row) as cur:
                await cur.execute(
                    "SELECT sequence, entry_id, prev_hash, entry_hash, event_type, occurred_at, "
                    "       key_id, content_tag, nonce, ciphertext "
                    "FROM pilot_worm_audit "
                    "WHERE tenant_id = %s AND sequence > %s "
                    "ORDER BY sequence ASC LIMIT %s",
                    (self.tenant_id, after_sequence, limit),
                )
                rows = await cur.fetchall()
        entries: list[dict[str, Any]] = []
        for row in rows:
            opened = self._cipher.open(
                self.tenant_id,
                "worm-audit",
                row["entry_id"],
                {
                    "revision": row["sequence"],
                    "key_id": row["key_id"],
                    "content_tag": row["content_tag"],
                    "nonce": row["nonce"],
                    "ciphertext": row["ciphertext"],
                },
            )
            entries.append(opened)
        return entries

    async def verify_chain(self) -> dict[str, Any]:
        """Decrypt and verify full contiguous hash chain for the authenticated tenant."""
        self._principal.require("evidence:read")
        self._principal.require("evidence:decrypt")
        entries = await self.list_entries(after_sequence=0, limit=5000)
        expected_prev = GENESIS_HASH
        expected_seq = 1
        head_hash = GENESIS_HASH
        for entry in entries:
            seq = entry.get("sequence")
            if seq != expected_seq or entry.get("prev_hash") != expected_prev:
                return {
                    "schema_version": "clearproof-worm-verification-v1",
                    "tenant_id": self.tenant_id,
                    "valid": False,
                    "entry_count": len(entries),
                    "head_hash": head_hash,
                    "first_broken_sequence": expected_seq,
                }
            recomputed = compute_worm_entry_hash(
                tenant_id=entry["tenant_id"],
                sequence=seq,
                prev_hash=entry["prev_hash"],
                event_type=entry["event_type"],
                actor_id=entry["actor_id"],
                transfer_ref=entry["transfer_ref"],
                occurred_at=entry["occurred_at"],
                metadata=entry["metadata"],
            )
            if recomputed != entry.get("entry_hash"):
                return {
                    "schema_version": "clearproof-worm-verification-v1",
                    "tenant_id": self.tenant_id,
                    "valid": False,
                    "entry_count": len(entries),
                    "head_hash": head_hash,
                    "first_broken_sequence": seq,
                }
            expected_prev = recomputed
            head_hash = recomputed
            expected_seq += 1
        return {
            "schema_version": "clearproof-worm-verification-v1",
            "tenant_id": self.tenant_id,
            "valid": True,
            "entry_count": len(entries),
            "head_hash": head_hash,
            "first_broken_sequence": None,
        }

    async def sign_checkpoint(self, signing_key: Ed25519PrivateKey, *, signed_at: int) -> WormAuditCheckpoint:
        verification = await self.verify_chain()
        if not verification["valid"] or verification["entry_count"] == 0:
            raise ValueError("Cannot sign checkpoint for empty or corrupted WORM audit chain")
        return sign_worm_checkpoint(
            tenant_id=self.tenant_id,
            from_sequence=1,
            to_sequence=verification["entry_count"],
            entry_count=verification["entry_count"],
            head_hash=verification["head_hash"],
            signed_at=signed_at,
            signing_key=signing_key,
        )
