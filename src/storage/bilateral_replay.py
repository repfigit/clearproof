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


def _validate_optional_digest(value: str | None) -> str | None:
    if value is None:
        return None
    if type(value) is not str or not _HEX32.fullmatch(value):
        raise ValueError("Invalid bilateral request_digest")
    return value


class BilateralReplayStore:
    """Atomic cross-worker replay guard and signed-response cache backed by `pilot_bilateral_replay`."""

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

    async def get_cached_response(self, recipient_did: str, request_id: str) -> dict | None:
        """Return persisted replay binding and signed response JSON for `(recipient_did, request_id)`."""
        recipient = _validate_did(recipient_did, "recipient_did")
        req_id = _validate_request_id(request_id)
        async with self._db.connection() as conn, conn.cursor() as cur:
            await cur.execute(
                "SELECT sender_did, request_digest, response_json "
                "FROM pilot_bilateral_replay WHERE recipient_did = %s AND request_id = %s",
                (recipient, req_id),
            )
            row = await cur.fetchone()
        if row is None:
            return None
        return {"sender_did": row[0], "request_digest": row[1], "response_json": row[2]}

    async def claim_on_conn(
        self,
        conn,
        recipient_did: str,
        request_id: str,
        *,
        sender_did: str,
        received_at: int,
        request_digest: str | None = None,
        response_json: str | None = None,
    ) -> tuple[bool, dict | None]:
        """Atomically record `(recipient_did, request_id)` inside the caller's transaction.

        Returns ``(True, None)`` when newly claimed, or ``(False, existing_row_dict)`` on conflict.
        """
        recipient = _validate_did(recipient_did, "recipient_did")
        req_id = _validate_request_id(request_id)
        sender = _validate_did(sender_did, "sender_did")
        digest = _validate_optional_digest(request_digest)
        if type(received_at) is not int or not 0 <= received_at < 2**53:
            raise ValueError("Invalid received_at timestamp")
        if response_json is not None and (type(response_json) is not str or not response_json):
            raise ValueError("Invalid cached response_json")
        async with conn.cursor() as cur:
            await cur.execute(
                """
                INSERT INTO pilot_bilateral_replay
                    (recipient_did, request_id, sender_did, received_at, request_digest, response_json)
                VALUES (%s, %s, %s, %s, %s, %s)
                ON CONFLICT (recipient_did, request_id) DO NOTHING
                RETURNING request_id
                """,
                (recipient, req_id, sender, received_at, digest, response_json),
            )
            if (await cur.fetchone()) is not None:
                return True, None
            await cur.execute(
                "SELECT sender_did, request_digest, response_json "
                "FROM pilot_bilateral_replay WHERE recipient_did = %s AND request_id = %s",
                (recipient, req_id),
            )
            row = await cur.fetchone()
            existing = (
                {"sender_did": row[0], "request_digest": row[1], "response_json": row[2]} if row is not None else None
            )
            return False, existing

    async def claim_or_get(
        self,
        recipient_did: str,
        request_id: str,
        *,
        sender_did: str,
        received_at: int,
        request_digest: str | None = None,
        response_json: str | None = None,
    ) -> tuple[bool, dict | None]:
        """Atomically claim `(recipient_did, request_id)` in its own transaction, returning cached row on conflict."""
        async with self._db.connection() as conn, conn.transaction():
            return await self.claim_on_conn(
                conn,
                recipient_did,
                request_id,
                sender_did=sender_did,
                received_at=received_at,
                request_digest=request_digest,
                response_json=response_json,
            )

    async def claim(
        self,
        recipient_did: str,
        request_id: str,
        *,
        sender_did: str,
        received_at: int,
        request_digest: str | None = None,
        response_json: str | None = None,
    ) -> bool:
        """Atomically record `(recipient_did, request_id)`; return False if already claimed."""
        claimed, _ = await self.claim_or_get(
            recipient_did,
            request_id,
            sender_did=sender_did,
            received_at=received_at,
            request_digest=request_digest,
            response_json=response_json,
        )
        return claimed
