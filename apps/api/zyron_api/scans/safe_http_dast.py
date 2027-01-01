"""Bounded, non-destructive HTTP assessment probes for explicitly authorized origins.

The adapter performs one CORS preflight and two API-schema discovery GETs. It never
follows redirects, sends credentials, submits forms, mutates application state, or
reads response bodies. DNS answers are validated as a complete set and the socket is
pinned to a validated address while TLS verification uses the authorized hostname.
"""
from __future__ import annotations

import asyncio
import socket
import ssl
from ipaddress import IPv4Address, IPv6Address
from urllib.parse import urlsplit

from zyron_api.policy.network import validate_resolved_addresses
from zyron_api.policy.scope import ScopeSnapshot, enforce_scope
from zyron_api.scans import http_assessment

MAX_RESPONSE_HEADERS = 16_384
PROBE_ORIGIN = "https://zyron-assessment.invalid"
API_SCHEMA_PATHS = ("/openapi.json", "/swagger.json")
SAFE_DISCOVERY_PATHS = frozenset({
    "/", "/robots.txt", "/sitemap.xml", "/openapi.json", "/swagger.json",
    "/swagger.yaml", "/api-docs", "/redoc", "/.well-known/security.txt",
    "/.well-known/openid-configuration", "/.well-known/oauth-authorization-server",
    "/.well-known/change-password", "/graphql", "/graphiql",
    "/api", "/api/v1", "/health", "/status", "/metrics",
})


async def _resolve_public(hostname: str, port: int) -> tuple[IPv4Address | IPv6Address, ...]:
    loop = asyncio.get_running_loop()
    results = await loop.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    return validate_resolved_addresses(item[4][0] for item in results)


async def _request_headers(
    origin: str, *, method: str, path: str, extra_headers: tuple[tuple[str, str], ...] = (),
) -> tuple[int, dict[str, str], str]:
    """Send a single bounded HTTP request and return headers only."""
    if method not in {"GET", "OPTIONS"} or path not in SAFE_DISCOVERY_PATHS:
        raise ValueError("Unsupported safe assessment request")
    parsed = urlsplit(origin)
    hostname = parsed.hostname
    if hostname is None:
        raise ValueError("Authorized origin has no hostname")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    addresses = await _resolve_public(hostname, port)
    address = str(addresses[0])
    tls = ssl.create_default_context() if parsed.scheme == "https" else None
    async with asyncio.timeout(8):
        reader, writer = await asyncio.open_connection(
            host=address, port=port, ssl=tls,
            server_hostname=hostname if tls else None, limit=MAX_RESPONSE_HEADERS,
        )
        try:
            host_header = f"[{hostname}]" if ":" in hostname else hostname
            if parsed.port is not None:
                host_header = f"{host_header}:{parsed.port}"
            headers = [
                f"{method} {path} HTTP/1.1",
                f"Host: {host_header}",
                "User-Agent: Z-yron-Safe-Assessment/1.0",
                "Accept: application/json, */*;q=0.1",
                "Connection: close",
            ]
            headers.extend(f"{name}: {value}" for name, value in extra_headers)
            writer.write(("\r\n".join(headers) + "\r\n\r\n").encode("ascii"))
            await writer.drain()
            raw = await reader.readuntil(b"\r\n\r\n")
            if len(raw) > MAX_RESPONSE_HEADERS:
                raise ValueError("Response headers exceed 16 KiB")
            lines = raw.decode("iso-8859-1").split("\r\n")
            _, status = http_assessment.parse_status_line(lines[0])
            header_lines = [line for line in lines[1:] if line]
            if http_assessment.response_header_size(header_lines) > MAX_RESPONSE_HEADERS:
                raise ValueError("Response headers exceed 16 KiB")
            parsed_headers = http_assessment.parse_header_lines(header_lines)
            return status, parsed_headers, address
        finally:
            writer.close()
            await writer.wait_closed()


async def assess_safe_http_dast(
    origin: str, *, scope_snapshot: ScopeSnapshot, request_rate_per_minute: int,
) -> dict[str, object]:
    """Run bounded CORS-preflight and public API-schema discovery checks."""
    if not 1 <= request_rate_per_minute <= 120:
        raise ValueError("Request rate is outside the authorized policy")
    delay = 60 / request_rate_per_minute
    observations: list[dict[str, object]] = []
    issues: set[str] = set()

    enforce_scope(origin, scope_snapshot)
    status, headers, address = await _request_headers(
        origin, method="OPTIONS", path="/",
        extra_headers=(
            ("Origin", PROBE_ORIGIN),
            ("Access-Control-Request-Method", "GET"),
            ("Access-Control-Request-Headers", "content-type"),
        ),
    )
    allow_origin = headers.get("access-control-allow-origin", "").strip()
    allow_credentials = headers.get("access-control-allow-credentials", "").strip().lower()
    allow_methods = {
        method.strip().upper()
        for method in headers.get("access-control-allow-methods", "").split(",")
        if method.strip()
    }
    successful_preflight = 200 <= status < 300
    if (
        successful_preflight and allow_origin == PROBE_ORIGIN
        and allow_credentials == "true" and "GET" in allow_methods
    ):
        issues.add("cors-origin-reflection-with-credentials")
    elif successful_preflight and allow_origin == "*" and allow_credentials == "true":
        issues.add("cors-wildcard-with-credentials")
    elif successful_preflight and allow_origin == "*":
        issues.add("cors-wildcard-origin")
    observations.append({
        "check": "cors-preflight", "http_status": status,
        "allow_origin": allow_origin if allow_origin in {PROBE_ORIGIN, "*"} else "other",
        "allow_credentials": allow_credentials == "true",
        "resolved_address": address,
    })

    for path in API_SCHEMA_PATHS:
        await asyncio.sleep(delay)
        enforce_scope(origin, scope_snapshot)
        status, headers, address = await _request_headers(origin, method="GET", path=path)
        content_type = headers.get("content-type", "").split(";", 1)[0].strip().lower()
        exposed = status == 200 and (
            content_type in {"application/json", "application/vnd.oai.openapi"}
            or content_type.endswith("+json")
        )
        if exposed:
            issues.add("public-api-schema")
        observations.append({
            "check": "api-schema-discovery", "path": path,
            "http_status": status, "json_content_type": content_type in {
                "application/json", "application/vnd.oai.openapi"
            } or content_type.endswith("+json"),
            "publicly_reachable": exposed, "resolved_address": address,
        })

    return {
        "target_origin": origin,
        "scanner": "safe_http_dast",
        "requests_sent": len(observations),
        "redirects_followed": 0,
        "response_bodies_read": 0,
        "issues": sorted(issues),
        "observations": observations,
        "independent_verification": "not_available",
    }
