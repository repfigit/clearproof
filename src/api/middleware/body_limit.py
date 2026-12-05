"""Global request-body ceiling applied before routing, authentication and parsing.

FastAPI reads and parses a JSON body for Pydantic-model routes before it resolves
dependencies, so without this a caller with no credentials could make a worker buffer
an arbitrarily large body (e.g. on ``/auth/verify``). Routes that read bodies through
``read_private_body`` keep their own, smaller per-route limits.
"""

from __future__ import annotations

import json

MAX_REQUEST_BODY_BYTES = 1024 * 1024


class _BodyTooLarge(Exception):
    pass


class RequestBodyLimitMiddleware:
    def __init__(self, app, max_bytes: int = MAX_REQUEST_BODY_BYTES) -> None:
        if type(max_bytes) is not int or max_bytes <= 0:
            raise ValueError("max_bytes must be a positive integer")
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        for name, value in scope.get("headers", ()):
            if name == b"content-length":
                try:
                    declared = int(value)
                except ValueError:
                    await _reject(send, 400, "Invalid Content-Length header")
                    return
                if declared < 0:
                    await _reject(send, 400, "Invalid Content-Length header")
                    return
                if declared > self.max_bytes:
                    await _reject(send, 413, "Request exceeds the input limit")
                    return

        received = 0
        exceeded = False
        response_started = False

        async def limited_receive():
            nonlocal received, exceeded
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    exceeded = True
                    raise _BodyTooLarge
            return message

        async def tracking_send(message):
            nonlocal response_started
            if exceeded and not response_started:
                # Suppress any 400 body-parse error emitted when FastAPI catches _BodyTooLarge
                # inside request.json()/body() so the caller consistently receives HTTP 413.
                return
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except _BodyTooLarge:
            if response_started:
                raise
        if exceeded:
            await _reject(send, 413, "Request exceeds the input limit")


async def _reject(send, status: int, detail: str) -> None:
    body = json.dumps({"detail": detail}).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())],
        }
    )
    await send({"type": "http.response.body", "body": body})
