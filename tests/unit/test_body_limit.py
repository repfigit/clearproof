"""Global request-body ceiling: refused before routing, auth or JSON parsing."""

import httpx
import pytest
from fastapi import FastAPI, Request

from src.api.middleware.body_limit import MAX_REQUEST_BODY_BYTES, RequestBodyLimitMiddleware


def make_app(max_bytes=16):
    app = FastAPI()
    reached = []

    @app.post("/echo")
    async def echo(request: Request):
        reached.append(True)
        return {"size": len(await request.body())}

    app.add_middleware(RequestBodyLimitMiddleware, max_bytes=max_bytes)
    return app, reached


async def client_for(app):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


async def test_small_body_passes_through():
    app, reached = make_app()
    async with await client_for(app) as client:
        resp = await client.post("/echo", content=b"x" * 16)
    assert resp.status_code == 200 and resp.json() == {"size": 16}
    assert reached == [True]


async def test_declared_oversize_is_refused_before_the_route_runs():
    app, reached = make_app()
    async with await client_for(app) as client:
        resp = await client.post("/echo", content=b"x" * 17)
    assert resp.status_code == 413
    assert resp.json() == {"detail": "Request exceeds the input limit"}
    assert reached == []


async def test_streamed_body_without_length_is_cut_off():
    app, _ = make_app()

    async def chunks():
        for _ in range(4):
            yield b"x" * 8

    async with await client_for(app) as client:
        resp = await client.post("/echo", content=chunks())
    assert resp.status_code == 413


@pytest.mark.parametrize("value", [b"abc", b"-1"])
async def test_malformed_content_length_is_rejected(value):
    app, reached = make_app()
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        sent.append(message)

    scope = {"type": "http", "method": "POST", "path": "/echo", "headers": [(b"content-length", value)]}
    await app(scope, receive, send)
    assert sent[0]["status"] == 400
    assert reached == []


async def test_oversize_after_response_started_is_not_masked():
    sent = []

    async def inner(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await receive()

    middleware = RequestBodyLimitMiddleware(inner, max_bytes=4)

    async def receive():
        return {"type": "http.request", "body": b"x" * 10, "more_body": False}

    async def send(message):
        sent.append(message)

    with pytest.raises(Exception):
        await middleware({"type": "http", "headers": []}, receive, send)
    assert [m["status"] for m in sent if m["type"] == "http.response.start"] == [200]


async def test_non_http_scopes_pass_through_and_bad_limits_are_refused():
    seen = []

    async def inner(scope, receive, send):
        seen.append(scope["type"])

    await RequestBodyLimitMiddleware(inner)({"type": "lifespan"}, None, None)
    assert seen == ["lifespan"]
    for bad in (0, -1, 1.5):
        with pytest.raises(ValueError):
            RequestBodyLimitMiddleware(inner, max_bytes=bad)


async def test_api_app_refuses_oversized_unauthenticated_siwe_verify():
    from src.api.main import create_app

    app = create_app()
    async with await client_for(app) as client:
        resp = await client.post("/auth/verify", content=b"{" + b" " * MAX_REQUEST_BODY_BYTES + b"}")
    assert resp.status_code == 413


async def test_disconnect_messages_are_passed_through_uncounted():
    received = []

    async def inner(scope, receive, send):
        received.append(await receive())

    async def receive():
        return {"type": "http.disconnect"}

    await RequestBodyLimitMiddleware(inner, max_bytes=1)({"type": "http", "headers": []}, receive, None)
    assert received == [{"type": "http.disconnect"}]
