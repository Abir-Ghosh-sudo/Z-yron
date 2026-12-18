"""Remote Streamable HTTP entrypoint for a single registered Agent Hub connection.

Run one isolated process per connection token. Multi-tenant token-to-request
identity routing and OAuth authorization-server discovery are separate work.
"""
from __future__ import annotations

import hmac
import os
from collections.abc import Iterable
from typing import Any

import uvicorn
from mcp.server.transport_security import TransportSecuritySettings
from starlette.types import ASGIApp, Receive, Scope, Send


class AgentBearerMiddleware:
    """Require one process-scoped Agent Hub bearer token before MCP dispatch."""

    def __init__(self, app: ASGIApp, expected_token: str) -> None:
        if len(expected_token) < 20:
            raise ValueError("A valid Z-yron agent connection token is required")
        self.app = app
        self.expected_token = expected_token

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = {key.lower(): value for key, value in scope.get("headers", [])}
        authorization = headers.get(b"authorization", b"").decode("latin-1")
        scheme, separator, supplied = authorization.partition(" ")
        if (
            not separator
            or scheme.lower() != "bearer"
            or not supplied
            or not hmac.compare_digest(supplied, self.expected_token)
        ):
            body = b'{"error":"unauthorized","message":"A valid Z-yron agent bearer token is required."}'
            await send({
                "type": "http.response.start",
                "status": 401,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                    (b"www-authenticate", b"Bearer"),
                    (b"cache-control", b"no-store"),
                ],
            })
            await send({"type": "http.response.body", "body": body})
            return

        await self.app(scope, receive, send)


def _csv_env(name: str) -> list[str]:
    return [item.strip() for item in os.getenv(name, "").split(",") if item.strip()]


def build_http_app() -> ASGIApp:
    """Build a stateless Streamable HTTP MCP app with explicit host protection."""
    from zyron_api.agents.mcp_server import create_mcp_server

    token = os.getenv("ZYRON_AGENT_TOKEN", "").strip()
    if not token:
        raise RuntimeError("ZYRON_AGENT_TOKEN is required for remote MCP transport")

    allowed_hosts = _csv_env("ZYRON_MCP_ALLOWED_HOSTS")
    allowed_origins = _csv_env("ZYRON_MCP_ALLOWED_ORIGINS")
    if not allowed_hosts:
        raise RuntimeError(
            "ZYRON_MCP_ALLOWED_HOSTS must explicitly list the public MCP hostname "
            "(for example mcp.example.com,mcp.example.com:*)"
        )

    server = create_mcp_server(token)
    transport_security = TransportSecuritySettings(
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
    )
    mcp_app = server.streamable_http_app(
        streamable_http_path="/mcp",
        stateless_http=True,
        json_response=True,
        max_request_body_size=1_048_576,
        transport_security=transport_security,
        host="0.0.0.0",
    )
    return AgentBearerMiddleware(mcp_app, token)


def main() -> None:
    """Start the remote MCP service; terminate it to revoke process access."""
    host = os.getenv("ZYRON_MCP_BIND_HOST", "0.0.0.0")
    port = int(os.getenv("ZYRON_MCP_PORT", "8001"))
    if not 1 <= port <= 65535:
        raise SystemExit("ZYRON_MCP_PORT must be between 1 and 65535")
    app = build_http_app()
    uvicorn.run(app, host=host, port=port, access_log=False)


if __name__ == "__main__":
    main()
