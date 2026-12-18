from __future__ import annotations

import asyncio

from zyron_api.agents.http_server import AgentBearerMiddleware


def _request_headers(authorization: bytes = b"") -> list[tuple[bytes, bytes]]:
    headers = [(b"host", b"mcp.example.test")]
    if authorization:
        headers.append((b"authorization", authorization))
    return headers


def test_remote_mcp_rejects_missing_bearer_token() -> None:
    called = False

    async def app(scope, receive, send):
        nonlocal called
        called = True

    middleware = AgentBearerMiddleware(app, "zyr_agent_" + "a" * 40)
    sent: list[dict] = []

    async def run() -> None:
        await middleware(
            {"type": "http", "method": "POST", "headers": _request_headers()},
            lambda: None,
            sent.append,
        )

    asyncio.run(run())
    assert called is False
    assert sent[0]["status"] == 401
    assert (b"cache-control", b"no-store") in sent[0]["headers"]


def test_remote_mcp_accepts_matching_bearer_token() -> None:
    called = False
    token = "zyr_agent_" + "b" * 40

    async def app(scope, receive, send):
        nonlocal called
        called = True

    middleware = AgentBearerMiddleware(app, token)

    async def run() -> None:
        await middleware(
            {
                "type": "http",
                "method": "POST",
                "headers": _request_headers(f"Bearer {token}".encode()),
            },
            lambda: None,
            lambda message: None,
        )

    asyncio.run(run())
    assert called is True


def test_remote_mcp_rejects_wrong_bearer_token() -> None:
    called = False

    async def app(scope, receive, send):
        nonlocal called
        called = True

    middleware = AgentBearerMiddleware(app, "zyr_agent_" + "c" * 40)

    async def run() -> None:
        await middleware(
            {
                "type": "http",
                "method": "POST",
                "headers": _request_headers(b"Bearer wrong-token"),
            },
            lambda: None,
            lambda message: None,
        )

    asyncio.run(run())
    assert called is False
