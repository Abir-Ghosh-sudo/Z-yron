from __future__ import annotations

import pytest

from zyron_api.agents.http_server import build_http_app


def test_remote_mcp_requires_oauth_issuer_and_resource(monkeypatch) -> None:
    monkeypatch.delenv("ZYRON_OAUTH_ISSUER_URL", raising=False)
    monkeypatch.delenv("ZYRON_MCP_RESOURCE_URL", raising=False)
    with pytest.raises(RuntimeError, match="ZYRON_OAUTH_ISSUER_URL"):
        build_http_app()


def test_remote_mcp_requires_https_resource_outside_localhost(monkeypatch) -> None:
    monkeypatch.setenv("ZYRON_OAUTH_ISSUER_URL", "https://identity.example.test/")
    monkeypatch.setenv("ZYRON_MCP_RESOURCE_URL", "http://mcp.example.test/mcp")
    with pytest.raises(RuntimeError, match="must use HTTPS"):
        build_http_app()


def test_remote_mcp_requires_explicit_host_allowlist(monkeypatch) -> None:
    monkeypatch.setenv("ZYRON_OAUTH_ISSUER_URL", "https://identity.example.test/")
    monkeypatch.setenv("ZYRON_MCP_RESOURCE_URL", "https://mcp.example.test/mcp")
    monkeypatch.delenv("ZYRON_MCP_ALLOWED_HOSTS", raising=False)
    with pytest.raises(RuntimeError, match="ZYRON_MCP_ALLOWED_HOSTS"):
        build_http_app()
