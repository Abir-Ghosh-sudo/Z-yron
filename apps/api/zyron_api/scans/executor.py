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
from zyron_api.scans.safe_http_dast import assess_safe_http_dast
from zyron_api.scans.recon import run_recon
from zyron_api.scans.browser_agent import run_browser_assessment
from zyron_api.scans.planner import build_scan_plan
from zyron_api.scans.evidence import normalize_evidence, calculate_confidence
from zyron_api.scans.remediation import remediation_for, remediation_with_rag
from zyron_api.persistence.scan_tasks import persist_planned_task, finish_planned_task
from zyron_api.persistence.asset_graph import persist_asset_graph
from zyron_api.persistence.normalized_evidence import record_normalized_evidence
from zyron_api.persistence.findings import record_pipeline_finding
from zyron_api.orchestration.engine import OrchestrationEngine
from zyron_api.orchestration.models import AgentTask, TaskStatus, WorkflowPlan
from zyron_api.sandbox.scan_dispatch import execute_configured_sandbox_scan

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


def _browser_issue_indicators(browser_result: dict[str, Any]) -> list[str]:
    """Normalize browser metadata into conservative, non-confirming triage indicators."""
    issues: set[str] = set()
    for item in browser_result.get("cookie_security_findings", []):
        if not isinstance(item, dict):
            continue
        for issue in item.get("issues", []):
            if isinstance(issue, str) and issue in {
                "secure-attribute-absent", "httponly-attribute-absent",
                "samesite-attribute-absent", "samesite-none-without-secure",
            }:
                issues.add(f"cookie-{issue}")
    for item in browser_result.get("dom_security_findings", []):
        if not isinstance(item, dict):
            continue
        if item.get("type") == "inline-event-handlers-present":
            issues.add("dom-inline-event-handler")
        elif item.get("type") == "javascript-url-attributes-present":
            issues.add("dom-javascript-url")
    return sorted(issues)


async def execute_scan(scan: dict[str, Any]) -> None:
    """Execute a scope-planned scanner/agent DAG under the immutable scope snapshot."""
    scan_id = UUID(str(scan["scan_id"]))
    owner_id = str(scan["requested_by"])
    scope_id = str(scan["scope_snapshot_id"])
    snapshot = await get_scope_snapshot(scope_id, owner_id=owner_id)
    if snapshot is None:
        raise ScopeError("Persisted authorized scope was not found")
    if snapshot.owner_id != owner_id:
        raise ScopeError("Scope owner does not match scan requester")

    # Optional dedicated scanner execution is part of this leased scan coroutine.
    # Lease loss cancels the coroutine and the mTLS client forwards cancellation
    # to the remote worker, which kills only this scan-owned container.
    await execute_configured_sandbox_scan(scan, snapshot)

    plan = build_scan_plan(snapshot)
    for planned_task in plan.tasks:
        await persist_planned_task(scan_id=scan_id, task=planned_task)
        if planned_task.status == "unsupported":
            await finish_planned_task(
                scan_id=scan_id, task=planned_task, status="unsupported",
                result={"reason": planned_task.reason, "no_network_activity": True},
            )

    executable = [task for task in plan.tasks if task.status == "planned"]
    scanner_tasks = [task for task in executable if task.kind == "scanner"]
    if not scanner_tasks:
        raise RuntimeError("NO_SUPPORTED_SCANNER_FOR_SCOPE")

    task_lookup = {task.task_id: task for task in executable}
    workflow_tasks: list[AgentTask] = []
    for task in executable:
        agent_id = f"scanner:{task.tool_id}" if task.kind == "scanner" else f"agent:{task.tool_id}"
        workflow_tasks.append(AgentTask(
            task_id=task.task_id,
            agent_id=agent_id,
            objective=f"{task.reason} Target: {task.target_origin}",
            depends_on=task.depends_on,
            required_capabilities=(task.tool_id,),
            timeout_seconds=(
                180 if task.kind == "scanner"
                and task_lookup[task.task_id].tool_id == "browser_surface_discovery"
                else max(45, int(3 * 60 / snapshot.request_rate_per_minute + 15))
                if task.kind == "scanner"
                and task_lookup[task.task_id].tool_id == "safe_http_dast"
                else 45 if task.kind == "scanner" else 90
            ),
            max_attempts=1,
        ))

    last_scan_at: float | None = None
    async def scanner_executor(task: AgentTask, _results: dict[str, Any], _scope_id: str) -> dict[str, Any]:
        nonlocal last_scan_at
        planned = task_lookup[task.task_id]
        if planned.tool_id not in {"passive_http_metadata", "safe_http_dast", "browser_surface_discovery", "reconnaissance"}:
            raise RuntimeError("SCANNER_ADAPTER_NOT_REGISTERED")
        enforce_scope(planned.target_origin, snapshot)
        loop = asyncio.get_running_loop()
        if last_scan_at is not None:
            elapsed = loop.time() - last_scan_at
            await asyncio.sleep(max(0.0, 60 / snapshot.request_rate_per_minute - elapsed))
        last_scan_at = loop.time()

        try:
            if planned.tool_id == "reconnaissance":
                recon_result = await run_recon(
                    planned.target_origin, scope_snapshot=snapshot,
                )
                target_permissions = next(
                    target for target in snapshot.targets
                    if target.origin == planned.target_origin
                )
                crawl_result = None
                if target_permissions.allow_recursive_crawl:
                    crawl_result = await run_browser_assessment(
                        planned.target_origin,
                        scope_snapshot=snapshot,
                        max_pages=min(100, target_permissions.max_crawl_pages),
                        max_depth=target_permissions.max_crawl_depth,
                        timeout_ms=15_000,
                    )
                    recon_result["crawl"] = {
                        "visited_pages": crawl_result["visited_pages"],
                        "discovered_endpoints": crawl_result["discovered_endpoints"],
                        "api_endpoints": crawl_result["api_endpoints"],
                        "javascript_resources": (
                            crawl_result["javascript_resources"]
                            if target_permissions.allow_javascript_discovery else []
                        ),
                        "javascript_endpoints": (
                            crawl_result["javascript_endpoints"]
                            if target_permissions.allow_javascript_discovery else []
                        ),
                    }
                graph = recon_result["asset_graph"]
                for endpoint in recon_result["endpoints"]:
                    endpoint_path = endpoint.get("path", "/") if isinstance(endpoint, dict) else str(endpoint)
                    endpoint_value = (
                        f"{urlsplit(planned.target_origin).scheme}://"
                        f"{urlsplit(planned.target_origin).netloc}{endpoint_path}"
                    )
                    endpoint_id = f"endpoint:{endpoint_value}"
                    graph["assets"].append({
                        "id": endpoint_id, "type": "endpoint", "value": endpoint_value,
                    })
                    graph["relationships"].append({
                        "source": f"host:{urlsplit(planned.target_origin).hostname}",
                        "relation": "exposes_endpoint", "target": endpoint_id,
                    })
                if crawl_result and target_permissions.allow_javascript_discovery:
                    for script_url in crawl_result["javascript_resources"]:
                        script_id = f"technology:{script_url}"
                        graph["assets"].append({
                            "id": script_id, "type": "technology", "value": script_url,
                        })
                        graph["relationships"].append({
                            "source": f"host:{urlsplit(planned.target_origin).hostname}",
                            "relation": "loads_script", "target": script_id,
                        })
                    for endpoint_url in crawl_result["javascript_endpoints"]:
                        endpoint_id = f"endpoint:{endpoint_url}"
                        graph["assets"].append({
                            "id": endpoint_id, "type": "endpoint", "value": endpoint_url,
                        })
                        graph["relationships"].append({
                            "source": f"host:{urlsplit(planned.target_origin).hostname}",
                            "relation": "references_endpoint", "target": endpoint_id,
                        })
                await persist_asset_graph(
                    scan_id=scan_id,
                    scope_snapshot_id=snapshot.snapshot_id,
                    graph=graph,
                )
                await record_scan_evidence(
                    scan_id=scan_id, target_origin=planned.target_origin,
                    check_id="ZY-RECON-001", outcome="observed",
                    details={
                        "scope_snapshot_id": snapshot.snapshot_id,
                        "scanner": planned.tool_id,
                        "dns": recon_result["dns"],
                        "subdomains": recon_result["subdomains"],
                        "services": recon_result["services"],
                        "technology_fingerprint": recon_result["technology_fingerprint"],
                        "endpoints": recon_result["endpoints"],
                        "asset_graph": recon_result["asset_graph"],
                        "coverage": recon_result["coverage"],
                        "limitations": recon_result["limitations"],
                        "non_destructive": True,
                    },
                )
                return {
                    "target_origin": planned.target_origin,
                    "scanner": planned.tool_id,
                    "issues": [],
                    "dns": recon_result["dns"],
                    "subdomains": recon_result["subdomains"],
                    "services": recon_result["services"],
                    "technology_fingerprint": recon_result["technology_fingerprint"],
                    "endpoints": recon_result["endpoints"],
                    "asset_graph": recon_result["asset_graph"],
                    "coverage": recon_result["coverage"],
                    "limitations": recon_result["limitations"],
                }
            if planned.tool_id == "browser_surface_discovery":
                browser_result = await run_browser_assessment(
                    planned.target_origin,
                    scope_snapshot=snapshot,
                    max_pages=min(10, snapshot.targets[
                        next(i for i, item in enumerate(snapshot.targets)
                             if item.origin == planned.target_origin)
                    ].max_crawl_pages),
                    timeout_ms=15_000,
                )
                await record_scan_evidence(
                    scan_id=scan_id,
                    target_origin=planned.target_origin,
                    check_id="ZY-BROWSER-SURFACE-001",
                    outcome="observed",
                    details={
                        "scope_snapshot_id": snapshot.snapshot_id,
                        "scanner": planned.tool_id,
                        "visited_pages": browser_result["visited_pages"],
                        "discovered_endpoints": browser_result["discovered_endpoints"],
                        "api_endpoints": browser_result["api_endpoints"],
                        "request_count": len(browser_result["requests"]),
                        "response_count": len(browser_result["responses"]),
                        "blocked_request_count": len(browser_result["blocked_requests"]),
                        "login_attempted": browser_result["login_attempted"],
                        "login_success": browser_result["login_success"],
                        "authenticated_context_confirmed": browser_result["authenticated_context_confirmed"],
                        "form_observations": browser_result["form_observations"],
                        "dom_security_findings": browser_result["dom_security_findings"],
                        "cookie_security_findings": browser_result["cookie_security_findings"],
                        "response_header_findings": browser_result["response_header_findings"],
                        "session_persisted": False,
                        "non_destructive": True,
                    },
                )
                browser_issues = _browser_issue_indicators(browser_result)
                return {
                    "target_origin": planned.target_origin,
                    "scanner": planned.tool_id,
                    "issues": browser_issues,
                    "visited_pages": browser_result["visited_pages"],
                    "discovered_endpoints": browser_result["discovered_endpoints"],
                    "api_endpoints": browser_result["api_endpoints"],
                    "request_count": len(browser_result["requests"]),
                    "response_count": len(browser_result["responses"]),
                    "blocked_request_count": len(browser_result["blocked_requests"]),
                    "login_attempted": browser_result["login_attempted"],
                    "login_success": browser_result["login_success"],
                    "authenticated_context_confirmed": browser_result["authenticated_context_confirmed"],
                    "form_observations": browser_result["form_observations"],
                    "dom_security_findings": browser_result["dom_security_findings"],
                    "cookie_security_findings": browser_result["cookie_security_findings"],
                    "response_header_findings": browser_result["response_header_findings"],
                    "session_persisted": False,
                    "technique_ids": list(planned.technique_ids),
                }
            if planned.tool_id == "safe_http_dast":
                dast_result = await assess_safe_http_dast(
                    planned.target_origin, scope_snapshot=snapshot,
                    request_rate_per_minute=snapshot.request_rate_per_minute,
                )
                issues = list(dast_result["issues"])
                await record_scan_evidence(
                    scan_id=scan_id, target_origin=planned.target_origin,
                    check_id="ZY-SAFE-HTTP-DAST-001", outcome="observed",
                    details={
                        "scope_snapshot_id": snapshot.snapshot_id,
                        "scanner": planned.tool_id,
                        "authorized_modes": plan.authorized_modes,
                        "requests_sent": dast_result["requests_sent"],
                        "redirects_followed": 0,
                        "response_bodies_read": 0,
                        "observations": dast_result["observations"],
                        "issues": issues,
                        "non_destructive": True,
                    },
                )
                for issue in issues:
                    technique_id = http_assessment.issue_technique_id(issue)
                    if technique_id is None:
                        continue
                    normalized = normalize_evidence(
                        scan_id=str(scan_id), target_origin=planned.target_origin,
                        check_id=f"ZY-DAST-{technique_id}-{issue[:48]}",
                        technique_id=technique_id, outcome="observed",
                        details={
                            "issue": issue, "scanner": planned.tool_id,
                            "redirects_followed": 0, "response_bodies_read": 0,
                        },
                        signal_strength=0.6, reproducibility=0.6,
                        source_reliability=0.85, scope_valid=True,
                        independently_verified=False,
                    )
                    await record_normalized_evidence(
                        scan_id=scan_id, evidence=normalized,
                        provenance="authorized non-destructive HTTP DAST response headers",
                    )
                return {
                    **dast_result,
                    "issue_count": len(issues),
                    "technique_ids": list(planned.technique_ids),
                }

            status_code, headers, pinned_address, duplicate_headers = await _head(planned.target_origin)
            scheme = urlsplit(planned.target_origin).scheme
            missing = http_assessment.missing_security_headers(headers, scheme)
            issues = http_assessment.assessment_issues(headers, scheme, status_code)
            issues.extend(f"duplicate-security-header:{name}" for name in duplicate_headers)
            issues = sorted(set(issues))
            await record_security_header_findings(
                scan_id=scan_id, target_origin=planned.target_origin,
                missing_headers=missing,
            )
            await record_scan_evidence(
                scan_id=scan_id, target_origin=planned.target_origin,
                check_id="ZY-SCAN-PLAN-001", outcome="observed",
                details={
                    "scope_snapshot_id": snapshot.snapshot_id,
                    "scanner": planned.tool_id,
                    "authorized_modes": plan.authorized_modes,
                    "coverage": plan.coverage,
                    "unsupported_techniques": list(plan.unsupported_techniques),
                    "planned_techniques": list(planned.technique_ids),
                },
            )
            for issue in issues:
                technique_id = http_assessment.issue_technique_id(issue)
                if technique_id is None:
                    continue
                base_remediation = remediation_for(technique_id)
                normalized = normalize_evidence(
                    scan_id=str(scan_id), target_origin=planned.target_origin,
                    check_id=f"ZY-PASSIVE-{technique_id}-{issue[:60]}",
                    technique_id=technique_id, outcome="observed",
                    details={
                        "issue": issue, "http_status": status_code,
                        "scanner": planned.tool_id, "redirect_followed": False,
                        "remediation": base_remediation.recommendation if base_remediation else None,
                    },
                    signal_strength=0.55, reproducibility=0.35,
                    source_reliability=0.85, scope_valid=True,
                    independently_verified=False,
                )
                await record_normalized_evidence(
                    scan_id=scan_id, evidence=normalized,
                    provenance="authorized passive HTTP HEAD response metadata",
                )
            await record_scan_evidence(
                scan_id=scan_id, target_origin=planned.target_origin,
                check_id=CHECK_ID, outcome="observed",
                details={
                    "http_status": status_code,
                    "resolved_address": pinned_address,
                    "redirect_followed": False,
                    "missing_security_headers": missing,
                    "passive_assessment_issues": issues,
                    "present_security_headers": sorted(
                        name for name in SECURITY_HEADERS
                        if name in headers and (
                            name != "strict-transport-security" or scheme == "https"
                        )
                    ),
                },
            )
            return {
                "target_origin": planned.target_origin,
                "http_status": status_code,
                "issue_count": len(issues),
                "issues": issues,
                "missing_security_headers": missing,
                "technique_ids": list(planned.technique_ids),
                "independent_verification": "not_available",
            }
        except (OSError, TimeoutError, ValueError, asyncio.LimitOverrunError) as exc:
            dast_mode = planned.tool_id in {"safe_http_dast", "browser_surface_discovery"}
            await record_scan_evidence(
                scan_id=scan_id, target_origin=planned.target_origin,
                check_id="ZY-BROWSER-SURFACE-001" if planned.tool_id == "browser_surface_discovery" else "ZY-SAFE-HTTP-DAST-001" if dast_mode else CHECK_ID,
                outcome="error",
                details={"error_code": type(exc).__name__},
            )
            raise RuntimeError(
                "BROWSER_SURFACE_DISCOVERY_FAILED" if planned.tool_id == "browser_surface_discovery" else "SAFE_HTTP_DAST_FAILED" if dast_mode else "PASSIVE_HTTP_CHECK_FAILED"
            ) from None
        except Exception as exc:
            if planned.tool_id != "browser_surface_discovery":
                raise
            await record_scan_evidence(
                scan_id=scan_id, target_origin=planned.target_origin,
                check_id="ZY-BROWSER-SURFACE-001", outcome="error",
                details={"error_code": type(exc).__name__},
            )
            raise RuntimeError("BROWSER_SURFACE_DISCOVERY_FAILED") from None

    async def reviewer_executor(task: AgentTask, results: dict[str, Any], _scope_id: str) -> dict[str, Any]:
        planned = task_lookup[task.task_id]
        dependency = results.get(planned.depends_on[0]) if planned.depends_on else None
        if dependency is None or dependency.status != TaskStatus.SUCCEEDED:
            raise RuntimeError("SCANNER_RESULT_MISSING")
        scanner_output = dependency.output
        issue_list = scanner_output.get("issues", [])
        technique_ids = sorted({
            technique_id
            for issue in issue_list
            if (technique_id := http_assessment.issue_technique_id(issue)) is not None
        })
        recommendations = []
        for technique_id in technique_ids:
            guidance = await remediation_with_rag(
                owner_id=owner_id, technique_id=technique_id,
            )
            if guidance is not None:
                recommendations.append({
                    "technique_id": technique_id,
                    **guidance,
                    "confidence": 0.555,
                    "status": "potential",
                    "independent_verification": "not_available",
                })
                matching_issues = [
                    issue for issue in issue_list
                    if http_assessment.issue_technique_id(issue) == technique_id
                ]
                for issue in matching_issues:
                    confidence = calculate_confidence(
                        signal_strength=0.55, reproducibility=0.35,
                        source_reliability=0.85, scope_valid=True,
                        independently_verified=False,
                    )
                    await record_pipeline_finding(
                        scan_id=scan_id, agent_id="local-evidence-review",
                        category=(
                            "Session Security" if technique_id == 19
                            else "Cross-Site Scripting Indicators" if technique_id == 2
                            else "Browser Security" if technique_id in {23, 24}
                            else "Information Disclosure"
                        ),
                        severity="low", confidence=confidence, status="potential",
                        title=f"Passive assessment indicator: {issue}",
                        target=planned.target_origin,
                        evidence={
                            "issue": issue, "technique_id": technique_id,
                            "independent_verification": "not_available",
                            "scanner": str(scanner_output.get("scanner", "unknown")),
                            "source": "scope-authorized browser or HTTP metadata assessment",
                        },
                        remediation=str(guidance["recommendation"]),
                    )
        await record_scan_evidence(
            scan_id=scan_id, target_origin=planned.target_origin,
            check_id="ZY-AGENT-EVIDENCE-REVIEW-001", outcome="observed",
            details={
                "reviewer": "local_evidence_review",
                "scanner_task_id": planned.depends_on[0],
                "issue_count": len(issue_list),
                "recommendations": recommendations,
                "confirmed_findings": 0,
            },
        )
        return {
            "target_origin": planned.target_origin,
            "reviewed_issue_count": len(issue_list),
            "recommendations": recommendations,
            "confirmed_findings": 0,
        }

    engine = OrchestrationEngine({
        "scanner:passive_http_metadata": scanner_executor,
        "scanner:safe_http_dast": scanner_executor,
        "scanner:browser_surface_discovery": scanner_executor,
        "agent:local_evidence_review": reviewer_executor,
    })
    workflow = WorkflowPlan(
        workflow_id=str(scan_id), owner_id=owner_id,
        scope_snapshot_id=snapshot.snapshot_id,
        tasks=tuple(workflow_tasks), max_concurrency=1,
        allow_partial_results=False,
    )
    state = await engine.run(workflow)

    for planned in executable:
        result = state.results.get(planned.task_id)
        if result is None or result.status != TaskStatus.SUCCEEDED:
            await finish_planned_task(
                scan_id=scan_id, task=planned, status="failed",
                result={"error_code": result.error_code if result else "TASK_RESULT_MISSING"},
            )
            raise RuntimeError("SCAN_WORKFLOW_TASK_FAILED")
        await finish_planned_task(
            scan_id=scan_id, task=planned, status="completed",
            result=result.output,
        )

    await record_scan_evidence(
        scan_id=scan_id, target_origin=snapshot.targets[0].origin,
        check_id="ZY-SCAN-COVERAGE-001", outcome="observed",
        details={
            "coverage": plan.coverage,
            "unsupported_techniques": list(plan.unsupported_techniques),
            "authorized_modes": plan.authorized_modes,
            "scanner_tasks": len(scanner_tasks),
            "agent_tasks": sum(task.kind == "agent" for task in executable),
            "independent_validation": "not_available_for_current_passive_adapter",
            "dynamic_dast_complete": False,
        },
    )
