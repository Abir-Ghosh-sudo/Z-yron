"""Fail-closed passive HTTP metadata executor for explicitly authorized scopes.

Only HEAD requests are sent. Redirects are never followed, DNS answers are validated
as a complete set, and the TCP connection is pinned to one validated address while
TLS SNI/certificate verification uses the authorized hostname.
"""
from __future__ import annotations

import asyncio
import ssl
import socket
from ipaddress import IPv4Address, IPv6Address
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

from zyron_api.persistence.evidence import (
    record_scan_evidence,
    record_security_header_findings,
)
from zyron_api.persistence.postgres import get_scope_snapshot
from zyron_api.policy.network import validate_resolved_addresses
from zyron_api.policy.scope import ScopeError, enforce_scope

CHECK_ID = "ZY-PASSIVE-HTTP-HEADERS-001"
SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
)


async def _resolve_public(hostname: str, port: int) -> tuple[IPv4Address | IPv6Address, ...]:
    loop = asyncio.get_running_loop()
    results = await loop.getaddrinfo(
        hostname, port, type=socket.SOCK_STREAM
    )
    return validate_resolved_addresses(item[4][0] for item in results)


async def _head(origin: str) -> tuple[int, dict[str, str], str]:
    parsed = urlsplit(origin)
    hostname = parsed.hostname
    if hostname is None:
        raise ScopeError("Authorized origin has no hostname")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    addresses = await _resolve_public(hostname, port)
    address = str(addresses[0])
    tls = ssl.create_default_context() if parsed.scheme == "https" else None
    async with asyncio.timeout(8):
        reader, writer = await asyncio.open_connection(
            host=address,
            port=port,
            ssl=tls,
            server_hostname=hostname if tls else None,
            limit=16_384,
        )
        try:
            authority = f"[{hostname}]" if ":" in hostname else hostname
            if parsed.port is not None:
                authority = f"{authority}:{parsed.port}"
            request = (
                f"HEAD / HTTP/1.1\r\nHost: {authority}\r\n"
                "User-Agent: Z-yron-Passive-Assessment/1.0\r\n"
                "Accept: */*\r\nConnection: close\r\n\r\n"
            )
            writer.write(request.encode("ascii"))
            await writer.drain()
            raw = await reader.readuntil(b"\r\n\r\n")
            if len(raw) > 16_384:
                raise ValueError("Response headers exceed 16 KiB")
            lines = raw.decode("iso-8859-1").split("\r\n")
            parts = lines[0].split(" ", 2)
            if len(parts) < 2 or not parts[1].isdigit():
                raise ValueError("Malformed HTTP status line")
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    name, value = line.split(":", 1)
                    key = name.strip().lower()
                    clean_value = value.strip()[:2048]
                    if key == "set-cookie" and key in headers:
                        # Preserve cookie boundaries; Set-Cookie is not a list header.
                        headers[key] += "\\n" + clean_value
                    else:
                        headers[key] = clean_value
            return int(parts[1]), headers, address
        finally:
            writer.close()
            await writer.wait_closed()


def _missing_security_headers(headers: dict[str, str], scheme: str) -> list[str]:
    required = SECURITY_HEADERS if scheme == "https" else tuple(
        name for name in SECURITY_HEADERS if name != "strict-transport-security"
    )
    return [name for name in required if name not in headers]


def _server_disclosure(headers: dict[str, str]) -> list[str]:
    """Return header names that disclose implementation details."""
    return [name for name in ("server", "x-powered-by", "x-aspnet-version")
            if headers.get(name)]


def _cookie_issues(headers: dict[str, str]) -> list[str]:
    """Inspect the combined Set-Cookie value without retaining cookie contents."""
    value = headers.get("set-cookie", "")
    if not value:
        return []

    issues: set[str] = set()
    for cookie in value.splitlines():
        # Attribute names must match exactly; substring checks misclassify
        # values such as "insecure=true" as the Secure attribute.
        attributes = {
            part.strip().partition("=")[0].strip().lower()
            for part in cookie.split(";")[1:]
            if part.strip()
        }
        if "secure" not in attributes:
            issues.add("cookie-missing-secure")
        if "httponly" not in attributes:
            issues.add("cookie-missing-httponly")
        if not any(
            part.strip().lower().startswith("samesite=")
            for part in cookie.split(";")[1:]
        ):
            issues.add("cookie-missing-samesite")
    return sorted(issues)


def _cache_issues(headers: dict[str, str]) -> list[str]:
    """Flag potentially unsafe cache directives without inspecting response bodies."""
    cache = headers.get("cache-control", "").lower()
    if not cache:
        return ["cache-control-absent"]
    if "public" in cache and ("set-cookie" in headers or "authorization" in headers):
        return ["personalized-response-publicly-cacheable"]
    return []


def _csp_issues(headers: dict[str, str]) -> list[str]:
    """Identify high-risk CSP directives from the policy header."""
    csp = headers.get("content-security-policy", "").lower()
    if not csp:
        return ["csp-absent"]
    issues = []
    if "'unsafe-inline'" in csp:
        issues.append("csp-unsafe-inline")
    if "'unsafe-eval'" in csp:
        issues.append("csp-unsafe-eval")
    if "default-src" not in csp:
        issues.append("csp-default-src-absent")
    return issues


def _cors_issues(headers: dict[str, str]) -> list[str]:
    """Detect wildcard CORS combined with credential allowance."""
    origin = headers.get("access-control-allow-origin", "").strip()
    credentials = headers.get("access-control-allow-credentials", "").strip().lower()
    if origin == "*" and credentials == "true":
        return ["cors-wildcard-with-credentials"]
    if origin == "*":
        return ["cors-wildcard-origin"]
    return []


def _hsts_issues(headers: dict[str, str], scheme: str) -> list[str]:
    """Check HTTPS HSTS presence and minimum advertised max-age."""
    if scheme != "https":
        return []
    value = headers.get("strict-transport-security", "").lower()
    if not value:
        return ["hsts-absent"]
    for directive in value.split(";"):
        key, _, raw = directive.strip().partition("=")
        if key == "max-age":
            try:
                if int(raw.strip('"')) < 15_552_000:
                    return ["hsts-short-max-age"]
            except ValueError:
                return ["hsts-invalid-max-age"]
            return []
    return ["hsts-max-age-absent"]


def _referrer_policy_issues(headers: dict[str, str]) -> list[str]:
    value = headers.get("referrer-policy", "").lower().strip()
    if not value:
        return ["referrer-policy-absent"]
    if value in {"unsafe-url", "no-referrer-when-downgrade"}:
        return ["referrer-policy-weak"]
    return []


def _permissions_policy_issues(headers: dict[str, str]) -> list[str]:
    value = headers.get("permissions-policy", "").lower()
    if not value:
        return ["permissions-policy-absent"]
    if "*" in value:
        return ["permissions-policy-wildcard"]
    return []


def _status_issues(status_code: int) -> list[str]:
    """Describe unusual HTTP status classes without treating them as vulnerabilities."""
    if status_code >= 500:
        return ["http-server-error"]
    if status_code in {401, 403}:
        return ["http-access-restricted"]
    return []


async def execute_scan(scan: dict[str, Any]) -> None:
    """Execute only passive HTTP header checks within a current immutable scope."""
    scan_id = UUID(str(scan["scan_id"]))
    owner_id = str(scan["requested_by"])
    scope_id = str(scan["scope_snapshot_id"])
    snapshot = await get_scope_snapshot(scope_id, owner_id=owner_id)
    if snapshot is None:
        raise ScopeError("Persisted authorized scope was not found")
    if snapshot.owner_id != owner_id:
        raise ScopeError("Scope owner does not match scan requester")
    if "passive" not in snapshot.allowed_test_categories:
        raise ScopeError("No implemented passive checks are authorized for this scan")

    for target_index, target in enumerate(snapshot.targets):
        if target_index:
            await asyncio.sleep(60 / snapshot.request_rate_per_minute)
        enforce_scope(target.origin, snapshot)
        try:
            status_code, headers, pinned_address = await _head(target.origin)
            scheme = urlsplit(target.origin).scheme
            missing = _missing_security_headers(headers, scheme)
            passive_issues = sorted(set(
                _server_disclosure(headers)
                + _cookie_issues(headers)
                + _cache_issues(headers)
                + _csp_issues(headers)
                + _cors_issues(headers)
                + _hsts_issues(headers, scheme)
                + _referrer_policy_issues(headers)
                + _permissions_policy_issues(headers)
                + _status_issues(status_code)
            ))
            await record_security_header_findings(
                scan_id=scan_id,
                target_origin=target.origin,
                missing_headers=missing,
            )
            await record_scan_evidence(
                scan_id=scan_id,
                target_origin=target.origin,
                check_id=CHECK_ID,
                outcome="observed",
                details={
                    "http_status": status_code,
                    "resolved_address": pinned_address,
                    "redirect_followed": False,
                    "missing_security_headers": missing,
                    "passive_assessment_issues": passive_issues,
                    "present_security_headers": sorted(
                        name for name in SECURITY_HEADERS if name in headers and (name != "strict-transport-security" or urlsplit(target.origin).scheme == "https")
                    ),
                },
            )
        except (OSError, TimeoutError, ValueError, asyncio.LimitOverrunError) as exc:
            await record_scan_evidence(
                scan_id=scan_id,
                target_origin=target.origin,
                check_id=CHECK_ID,
                outcome="error",
                details={"error_code": type(exc).__name__},
            )
            raise RuntimeError("PASSIVE_HTTP_CHECK_FAILED") from None
