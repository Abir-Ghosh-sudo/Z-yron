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
from zyron_api.scans import http_assessment
from zyron_api.scans.planner import build_scan_plan
from zyron_api.scans.evidence import normalize_evidence
from zyron_api.scans.remediation import remediation_for
from zyron_api.persistence.scan_tasks import persist_planned_task, finish_planned_task
from zyron_api.persistence.normalized_evidence import record_normalized_evidence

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


async def _head(origin: str) -> tuple[int, dict[str, str], str, list[str]]:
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
            _, status_code = http_assessment.parse_status_line(lines[0])
            header_lines = [line for line in lines[1:] if line]
            if http_assessment.response_header_size(header_lines) > 16_384:
                raise ValueError("Response headers exceed 16 KiB")
            duplicate_headers = http_assessment.duplicate_security_headers(header_lines)
            headers = http_assessment.parse_header_lines(header_lines)
            return status_code, headers, address, duplicate_headers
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
    """Inspect cookie attributes without retaining cookie contents."""
    return http_assessment.cookie_issues(headers)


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
    plan = build_scan_plan(snapshot)
    for planned_task in plan.tasks:
        await persist_planned_task(scan_id=scan_id, task=planned_task)
        if planned_task.status == "unsupported":
            await finish_planned_task(
                scan_id=scan_id, task=planned_task, status="unsupported",
                result={"reason": planned_task.reason, "no_network_activity": True},
            )

    passive_tasks = {
        task.target_origin: task for task in plan.tasks
        if task.tool_id == "passive_http_metadata" and task.status == "planned"
    }
    if not passive_tasks:
        raise RuntimeError("NO_SUPPORTED_SCANNER_FOR_SCOPE")

    for target_index, target in enumerate(snapshot.targets):
        if target_index:
            await asyncio.sleep(60 / snapshot.request_rate_per_minute)
        enforce_scope(target.origin, snapshot)
        task = passive_tasks.get(target.origin)
        if task is None:
            await record_scan_evidence(
                scan_id=scan_id, target_origin=target.origin,
                check_id="ZY-SCAN-PLAN-001", outcome="blocked",
                details={
                    "scope_snapshot_id": snapshot.snapshot_id,
                    "authorized_modes": plan.authorized_modes,
                    "coverage": plan.coverage,
                    "unsupported_techniques": list(plan.unsupported_techniques),
                    "reason": "No implemented scanner adapter matches this target's authorized modes.",
                },
            )
            continue
        try:
            status_code, headers, pinned_address, duplicate_headers = await _head(target.origin)
            scheme = urlsplit(target.origin).scheme
            missing = http_assessment.missing_security_headers(headers, scheme)
            passive_issues = http_assessment.assessment_issues(
                headers, scheme, status_code
            )
            passive_issues.extend(
                f"duplicate-security-header:{name}" for name in duplicate_headers
            )
            passive_issues = sorted(set(passive_issues))
            await record_security_header_findings(
                scan_id=scan_id,
                target_origin=target.origin,
                missing_headers=missing,
            )
            plan_details = {
                "scope_snapshot_id": snapshot.snapshot_id,
                "scanner": task.tool_id,
                "authorized_modes": plan.authorized_modes,
                "coverage": plan.coverage,
                "unsupported_techniques": list(plan.unsupported_techniques),
                "planned_techniques": list(task.technique_ids),
            }
            await record_scan_evidence(
                scan_id=scan_id, target_origin=target.origin,
                check_id="ZY-SCAN-PLAN-001", outcome="observed",
                details=plan_details,
            )
            for issue in passive_issues:
                technique_id = 23 if issue.startswith("cors-") else 40 if issue.startswith("server-") else 34 if "cache" in issue else 40
                normalized = normalize_evidence(
                    scan_id=str(scan_id), target_origin=target.origin,
                    check_id=f"ZY-PASSIVE-{technique_id}-{issue[:60]}",
                    technique_id=technique_id, outcome="observed",
                    details={"issue": issue, "http_status": status_code,
                             "scanner": task.tool_id, "redirect_followed": False,
                             "remediation": (remediation_for(technique_id).recommendation
                                             if remediation_for(technique_id) else None)},
                    signal_strength=0.55, reproducibility=0.35,
                    source_reliability=0.85, scope_valid=True,
                    independently_verified=False,
                )
                await record_normalized_evidence(
                    scan_id=scan_id, evidence=normalized,
                    provenance="authorized passive HTTP HEAD response metadata",
                )
            await finish_planned_task(
                scan_id=scan_id, task=task, status="completed",
                result={"http_status": status_code, "issue_count": len(passive_issues),
                        "evidence_check": CHECK_ID, "redirect_followed": False},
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
