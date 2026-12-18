"""Multi-tenant OAuth 2.1 Streamable HTTP MCP resource server."""
from __future__ import annotations

import os
from urllib.parse import urlparse

import uvicorn
from mcp.server.auth.settings import AuthSettings
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl
from starlette.types import ASGIApp

from zyron_api.agents.mcp_server import create_mcp_server
from zyron_api.agents.oauth import ZYronJWTVerifier


def _csv_env(name: str) -> list[str]:
    return [item.strip() for item in os.getenv(name, "").split(",") if item.strip()]


def build_http_app() -> ASGIApp:
    """Build one shared MCP resource server with request-scoped OAuth identity."""
    issuer = os.getenv("ZYRON_OAUTH_ISSUER_URL", "").strip()
    resource_url = os.getenv("ZYRON_MCP_RESOURCE_URL", "").strip()
    if not issuer or not resource_url:
        raise RuntimeError(
            "ZYRON_OAUTH_ISSUER_URL and ZYRON_MCP_RESOURCE_URL are required"
        )
    parsed_resource = urlparse(resource_url)
    if parsed_resource.scheme != "https" and parsed_resource.hostname not in {
        "localhost", "127.0.0.1"
    }:
        raise RuntimeError("ZYRON_MCP_RESOURCE_URL must use HTTPS outside local development")

    allowed_hosts = _csv_env("ZYRON_MCP_ALLOWED_HOSTS")
    if not allowed_hosts:
        raise RuntimeError("ZYRON_MCP_ALLOWED_HOSTS must explicitly list the MCP hostname")

    verifier = ZYronJWTVerifier()
    auth = AuthSettings(
        issuer_url=AnyHttpUrl(issuer),
        resource_server_url=AnyHttpUrl(resource_url),
        required_scopes=["mcp:connect"],
        scopes_supported=["mcp:connect", "assessments:read", "assessments:cancel"],
        # The verifier pins ZYRON_OAUTH_AUDIENCE and validates aud itself.
        validate_token_resource=False,
    )
    server = create_mcp_server(token_verifier=verifier, auth=auth)
    transport_security = TransportSecuritySettings(
        allowed_hosts=allowed_hosts,
        allowed_origins=_csv_env("ZYRON_MCP_ALLOWED_ORIGINS"),
    )
    return server.streamable_http_app(
        streamable_http_path="/mcp",
        stateless_http=True,
        json_response=True,
        max_request_body_size=1_048_576,
        transport_security=transport_security,
        host="0.0.0.0",
    )


def main() -> None:
    """Start the shared multi-tenant OAuth-protected MCP endpoint."""
    host = os.getenv("ZYRON_MCP_BIND_HOST", "0.0.0.0")
    port = int(os.getenv("ZYRON_MCP_PORT", "8001"))
    if not 1 <= port <= 65535:
        raise SystemExit("ZYRON_MCP_PORT must be between 1 and 65535")
    uvicorn.run(build_http_app(), host=host, port=port, access_log=False)


if __name__ == "__main__":
    main()
