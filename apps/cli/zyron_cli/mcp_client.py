"""Minimal generic MCP Streamable HTTP client for explicitly configured servers."""
from __future__ import annotations

import ipaddress
import json
from urllib.parse import urlsplit

import httpx


class MCPClientError(RuntimeError):
    """Raised when an external MCP server violates the supported transport contract."""


def validate_mcp_url(url: str) -> str:
    parsed = urlsplit(url)
    if parsed.scheme not in {"https", "http"} or not parsed.hostname:
        raise MCPClientError("MCP URL must be an absolute HTTP(S) URL")
    if parsed.username or parsed.password or parsed.fragment:
        raise MCPClientError("MCP URL must not contain credentials or fragments")
    if parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise MCPClientError("Remote MCP servers must use HTTPS")
    try:
        address = ipaddress.ip_address(parsed.hostname)
    except ValueError:
        address = None
    if address is not None and not address.is_loopback and (
        address.is_private or address.is_link_local or address.is_reserved or address.is_unspecified
    ):
        raise MCPClientError("Private and special-purpose IP literals are not allowed")
    return url.rstrip("/")


class MCPHTTPClient:
    """Small JSON-RPC client. Credentials are supplied per instance and never logged."""

    def __init__(self, url: str, bearer_token: str | None = None, timeout: float = 15.0) -> None:
        self.url = validate_mcp_url(url)
        if not 1 <= timeout <= 120:
            raise ValueError("timeout must be between 1 and 120 seconds")
        headers = {"Accept": "application/json, text/event-stream"}
        if bearer_token:
            headers["Authorization"] = f"Bearer {bearer_token}"
        self._client = httpx.AsyncClient(
            timeout=timeout, headers=headers, follow_redirects=False, verify=True,
        )
        self._request_id = 0
        self._session_id: str | None = None
        self.protocol_version = "2025-03-26"

    async def close(self) -> None:
        await self._client.aclose()

    async def _rpc(self, method: str, params: dict[str, object] | None = None) -> dict[str, object]:
        self._request_id += 1
        request_id = self._request_id
        body = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            body["params"] = params
        headers = {"MCP-Protocol-Version": self.protocol_version}
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        payload: dict[str, object] | None = None
        async with self._client.stream("POST", self.url, json=body, headers=headers) as response:
            session_id = response.headers.get("Mcp-Session-Id")
            if session_id:
                self._session_id = session_id
            if response.status_code >= 300:
                raise MCPClientError(f"MCP server returned HTTP {response.status_code}")
            content_type = response.headers.get("content-type", "").lower()
            if "text/event-stream" in content_type:
                async for line in response.aiter_lines():
                    if not line.startswith("data:"):
                        continue
                    try:
                        candidate = json.loads(line[5:].strip())
                    except json.JSONDecodeError:
                        continue
                    if (
                        isinstance(candidate, dict)
                        and candidate.get("jsonrpc") == "2.0"
                        and candidate.get("id") == request_id
                    ):
                        payload = candidate
                        break
            else:
                content = await response.aread()
                if len(content) > 1_048_576:
                    raise MCPClientError("MCP response exceeds 1 MiB")
                try:
                    candidate = json.loads(content)
                except (ValueError, UnicodeDecodeError) as exc:
                    raise MCPClientError("MCP server did not return a JSON response") from exc
                if isinstance(candidate, dict):
                    payload = candidate
        if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
            raise MCPClientError("Invalid MCP JSON-RPC envelope")
        if "error" in payload:
            error = payload["error"]
            message = error.get("message", "MCP request failed") if isinstance(error, dict) else "MCP request failed"
            raise MCPClientError(str(message)[:500])
        result = payload.get("result")
        if not isinstance(result, dict):
            raise MCPClientError("MCP result must be an object")
        return result

    async def _notify(self, method: str) -> None:
        response = await self._client.post(
            self.url,
            json={"jsonrpc": "2.0", "method": method},
            headers={
                "MCP-Protocol-Version": self.protocol_version,
                **({"Mcp-Session-Id": self._session_id} if self._session_id else {}),
            },
        )
        session_id = response.headers.get("Mcp-Session-Id")
        if session_id:
            self._session_id = session_id
        if response.status_code not in {200, 202, 204}:
            raise MCPClientError(f"MCP notification returned HTTP {response.status_code}")

    async def connect(self) -> dict[str, object]:
        result = await self._rpc("initialize", {
            "protocolVersion": self.protocol_version,
            "capabilities": {},
            "clientInfo": {"name": "zyron-agent-hub", "version": "1.0.0"},
        })
        if result.get("protocolVersion") != self.protocol_version:
            raise MCPClientError("MCP protocol version negotiation failed")
        await self._notify("notifications/initialized")
        return result

    async def discover(self) -> dict[str, object]:
        """Perform initialize, tools/list and a conservative capability handshake."""
        server = await self.connect()
        tools = await self.list_tools()
        return {
            "server": server.get("serverInfo", {}),
            "protocol_version": self.protocol_version,
            "tools": tools,
            "capabilities": resolve_capabilities(tools),
        }

    async def list_tools(self) -> list[dict[str, object]]:
        result = await self._rpc("tools/list")
        tools = result.get("tools")
        if not isinstance(tools, list) or len(tools) > 256:
            raise MCPClientError("MCP tools/list response is invalid or too large")
        return [item for item in tools if isinstance(item, dict)]

    async def call_tool(
        self, name: str, arguments: dict[str, object], capabilities: list[str],
    ) -> dict[str, object]:
        if not name or len(name) > 128:
            raise ValueError("Invalid MCP tool name")
        required = required_capability_for_tool(name)
        if required not in set(capabilities):
            raise PermissionError("Discovered MCP capabilities do not authorize this tool")
        result = await self._rpc("tools/call", {"name": name, "arguments": arguments})
        return result


def resolve_capabilities(tools: list[dict[str, object]]) -> list[str]:
    """Map advertised tool metadata to conservative capabilities, never permissions."""
    names = " ".join(
        str(item.get("name", "")).lower() + " " + str(item.get("description", "")).lower()
        for item in tools
    )
    capabilities = {"mcp_tools"}
    if any(term in names for term in ("read_file", "get_file", "list_files", "search_code")):
        capabilities.add("code_read")
    if any(term in names for term in ("write_file", "apply_patch", "edit_file")):
        capabilities.add("code_write_proposal")
    if any(term in names for term in ("run_test", "pytest", "test_command")):
        capabilities.add("test_execution")
    if any(term in names for term in ("http_request", "browser", "fetch_url")):
        capabilities.add("http_observation")
    return sorted(capabilities)



def required_capability_for_tool(name: str) -> str:
    """Conservative local mapping; unknown tools require only the MCP base capability."""
    normalized = name.lower()
    if any(term in normalized for term in ("read_file", "get_file", "list_files", "search_code")):
        return "code_read"
    if any(term in normalized for term in ("write_file", "apply_patch", "edit_file")):
        return "code_write_proposal"
    if any(term in normalized for term in ("run_test", "pytest", "test_command")):
        return "test_execution"
    if any(term in normalized for term in ("http_request", "browser", "fetch_url")):
        return "http_observation"
    return "mcp_tools"
