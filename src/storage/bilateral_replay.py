"""Durable PostgreSQL replay guard for inbound TRP-v3 bilateral requests across workers and restarts."""

from __future__ import annotations

import re

_HEX32 = re.compile(r"^[0-9a-f]{64}$")


def _validate_did(value: str, label: str) -> str:
    if type(value) is not str or not 1 <= len(value) <= 512:
        raise ValueError(f"Invalid {label}")
    return value


def _validate_request_id(value: str) -> str:
    if type(value) is not str or not _HEX32.fullmatch(value):
        raise ValueError("Invalid bilateral request_id")
    return value


class BilateralReplayStore:
    """Atomic cross-worker replay guard backed by Migration 32 (`pilot_bilateral_replay`)."""

    def __init__(self, db):
        self._db = db

    async def is_seen(self, recipient_did: str, request_id: str) -> bool:
        recipient = _validate_did(recipient_did, "recipient_did")
        req_id = _validate_request_id(request_id)
        async with self._db.connection() as conn, conn.cursor() as cur:
            await cur.execute(
                "SELECT 1 FROM pilot_bilateral_replay WHERE recipient_did = %s AND request_id = %s",
                (recipient, req_id),
            )
            return (await cur.fetchone()) is not None

    async def claim(
        self,
        recipient_did: str,
        request_id: str,
        *,
        sender_did: str,
        received_at: int,
    ) -> bool:
        """Atomically record `(recipient_did, request_id)`; return False if already claimed."""
        recipient = _validate_did(recipient_did, "recipient_did")
        req_id = _validate_request_id(request_id)
        sender = _validate_did(sender_did, "sender_did")
        if type(received_at) is not int or not 0 <= received_at < 2**53:
            raise ValueError("Invalid received_at timestamp")
        async with self._db.connection() as conn, conn.transaction(), conn.cursor() as cur:
            await cur.execute(
                """
                INSERT INTO pilot_bilateral_replay (recipient_did, request_id, sender_did, received_at)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (recipient_did, request_id) DO NOTHING
                RETURNING request_id
                """,
                (recipient, req_id, sender, received_at),
            )
            return (await cur.fetchone()) is not None
