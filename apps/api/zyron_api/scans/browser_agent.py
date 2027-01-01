"""Scope-enforced Playwright browser assessment primitives.

The browser is intentionally ephemeral: credentials and cookies are never persisted,
and every browser request is checked against the immutable authorization snapshot.
"""
from __future__ import annotations

import asyncio
from collections import deque
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from zyron_api.policy.scope import ScopeError, ScopeSnapshot, enforce_scope

_ALLOWED_REPLAY_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_MAX_RESPONSE_BYTES = 128_000


@dataclass
class BrowserAssessmentResult:
    """Bounded evidence collected during one ephemeral browser session."""

    visited_pages: list[str] = field(default_factory=list)
    discovered_endpoints: set[str] = field(default_factory=set)
    api_endpoints: set[str] = field(default_factory=set)
    javascript_resources: set[str] = field(default_factory=set)
    javascript_endpoints: set[str] = field(default_factory=set)
    requests: list[dict[str, Any]] = field(default_factory=list)
    responses: list[dict[str, Any]] = field(default_factory=list)
    blocked_requests: list[str] = field(default_factory=list)
    login_attempted: bool = False
    login_success: bool | None = None
    form_observations: list[dict[str, Any]] = field(default_factory=list)
    dom_security_findings: list[dict[str, Any]] = field(default_factory=list)


def validate_replay_method(method: str) -> str:
    """Permit only idempotent, non-state-changing request replay."""
    normalized = method.upper().strip()
    if normalized not in _ALLOWED_REPLAY_METHODS:
        raise ValueError("Only GET, HEAD, and OPTIONS requests may be replayed")
    return normalized


def mutate_query(url: str, changes: dict[str, str | None]) -> str:
    """Return a GET-only query mutation without changing the original URL."""
    if len(changes) > 12:
        raise ValueError("At most 12 query mutations are allowed")
    if any(not key or len(key) > 128 or (value is not None and len(value) > 2048)
           for key, value in changes.items()):
        raise ValueError("Query mutation keys or values exceed configured limits")
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("A valid HTTP(S) URL is required")
    pairs = [(key, value) for key, value in parse_qsl(parsed.query, keep_blank_values=True)
             if key not in changes]
    pairs.extend((key, value) for key, value in changes.items() if value is not None)
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(pairs), ""))



def _safe_url(url: str) -> str:
    """Redact common credential-like query parameters before storing evidence."""
    parsed = urlsplit(url)
    sensitive = ("token", "secret", "password", "passwd", "session", "auth", "api_key", "apikey", "code")
    query = [
        (key, "[REDACTED]" if any(term in key.lower() for term in sensitive) else value)
        for key, value in parse_qsl(parsed.query, keep_blank_values=True)
    ]
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, urlencode(query), ""))[:2048]


def _safe_header_snapshot(headers: dict[str, str]) -> dict[str, str]:
    """Remove credential-bearing headers from observable evidence."""
    sensitive = ("authorization", "cookie", "set-cookie", "token", "secret", "api-key", "apikey")
    return {
        key: value[:512] for key, value in headers.items()
        if not any(term in key.lower() for term in sensitive) and len(key) <= 128
    }


def _classify_form_metadata(form: dict[str, Any]) -> dict[str, Any]:
    """Classify bounded form metadata without retaining field values."""
    method = str(form.get("method", "get")).lower()
    names = [str(name).lower() for name in form.get("field_names", [])[:100]]
    csrf_markers = ("csrf", "xsrf", "authenticity", "requestverificationtoken")
    has_csrf_field = any(any(marker in name for marker in csrf_markers) for name in names)
    has_password = any(str(kind).lower() == "password" for kind in form.get("field_types", [])[:100])
    return {
        "method": method if method in {"get", "post"} else "other",
        "has_password_field": has_password,
        "has_csrf_field_name": has_csrf_field,
        "review_required": method == "post" and not has_csrf_field,
    }


def _analyze_cookie_metadata(
    cookies: list[dict[str, Any]], *, https_origin: bool = True,
) -> list[dict[str, Any]]:
    """Report cookie attribute concerns without retaining cookie values."""
    findings: list[dict[str, Any]] = []
    for cookie in cookies[:100]:
        name = str(cookie.get("name", ""))[:256]
        secure = bool(cookie.get("secure"))
        http_only = bool(cookie.get("http_only"))
        same_site = str(cookie.get("same_site") or "").lower()
        issues: list[str] = []
        if https_origin and not secure:
            issues.append("secure-attribute-absent")
        if not http_only:
            issues.append("httponly-attribute-absent")
        if same_site not in {"strict", "lax", "none"}:
            issues.append("samesite-attribute-absent")
        elif same_site == "none" and not secure:
            issues.append("samesite-none-without-secure")
        if issues:
            findings.append({
                "cookie_name": name,
                "issues": sorted(set(issues)),
                "review_required": True,
            })
    return findings


def _analyze_dom_security_metadata(metadata: dict[str, Any], page_url: str) -> list[dict[str, Any]]:
    """Turn non-executing DOM metadata into conservative review signals."""
    findings: list[dict[str, Any]] = []
    inline_handlers = metadata.get("inline_handler_count", 0)
    javascript_urls = metadata.get("javascript_url_count", 0)
    if type(inline_handlers) is int and inline_handlers > 0:
        findings.append({
            "type": "inline-event-handlers-present",
            "page": page_url,
            "count": min(inline_handlers, 1000),
            "review_required": True,
        })
    if type(javascript_urls) is int and javascript_urls > 0:
        findings.append({
            "type": "javascript-url-attributes-present",
            "page": page_url,
            "count": min(javascript_urls, 1000),
            "review_required": True,
        })
    return findings


def _analyze_response_security_headers(responses: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Summarize missing browser security headers from captured response metadata."""
    findings: list[dict[str, Any]] = []
    for response in responses[:250]:
        headers = response.get("headers")
        if not isinstance(headers, dict):
            continue
        url = str(response.get("url", ""))
        required = ["content-security-policy", "x-content-type-options", "referrer-policy"]
        if url.startswith("https://"):
            required.append("strict-transport-security")
        missing = [key for key in required if key not in headers]
        if missing:
            findings.append({
                "url": url,
                "missing_headers": missing,
                "review_required": True,
            })
    return findings


async def replay_request(
    context: Any,
    *,
    url: str,
    method: str,
    scope_snapshot: ScopeSnapshot,
    query_changes: dict[str, str | None] | None = None,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Replay a safe request in scope; mutation is limited to GET query/header variants."""
    normalized = validate_replay_method(method)
    target = mutate_query(url, query_changes or {}) if query_changes else url
    enforce_scope(target, scope_snapshot)
    safe_headers = headers or {}
    forbidden = ("authorization", "cookie", "host", "content-length", "connection",
                 "token", "secret", "api-key", "apikey")
    if any(any(term in key.lower() for term in forbidden) for key in safe_headers):
        raise ValueError("Credential, routing, and transport headers cannot be overridden")
    if len(safe_headers) > 20 or any(len(k) > 128 or len(v) > 2048 for k, v in safe_headers.items()):
        raise ValueError("Request headers exceed configured limits")
    response = await context.request.fetch(
        target,
        method=normalized,
        headers=safe_headers,
        max_redirects=0,
        timeout=10_000,
        fail_on_status_code=False,
    )
    response_headers = await response.all_headers()
    declared_length = response_headers.get("content-length")
    try:
        body_size = max(0, int(declared_length)) if declared_length is not None else None
    except ValueError:
        body_size = None
    return {
        "url": _safe_url(target),
        "method": normalized,
        "status": response.status,
        "headers": _safe_header_snapshot(response_headers),
        "body_bytes": min(body_size, _MAX_RESPONSE_BYTES) if body_size is not None else None,
        "body_truncated": body_size is not None and body_size > _MAX_RESPONSE_BYTES,
        "body_captured": False,
    }


async def run_browser_assessment(
    target_origin: str,
    *,
    scope_snapshot: ScopeSnapshot,
    max_pages: int = 8,
    max_depth: int = 2,
    login: dict[str, str] | None = None,
    timeout_ms: int = 15_000,
    replay_requests: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run a short-lived Chromium crawl with strict per-request scope enforcement."""
    enforce_scope(target_origin, scope_snapshot)
    if not 1 <= max_pages <= 100:
        raise ValueError("max_pages must be between 1 and 100")
    if not 0 <= max_depth <= 4:
        raise ValueError("max_depth must be between 0 and 4")
    if not 3_000 <= timeout_ms <= 30_000:
        raise ValueError("timeout_ms must be between 3000 and 30000")
    try:
        from playwright.async_api import async_playwright
    except ImportError as exc:
        raise RuntimeError(
            "Playwright is optional; install apps/api/requirements-browser.txt "
            "and run 'playwright install chromium'"
        ) from exc

    result = BrowserAssessmentResult()
    cookie_metadata: list[dict[str, Any]] = []
    replay_results: list[dict[str, Any]] = []
    queue: deque[tuple[str, int]] = deque([(target_origin, 0)])
    seen: set[str] = set()
    last_browser_request_at: float | None = None
    browser_request_count = 0
    max_browser_requests = min(60, scope_snapshot.request_rate_per_minute)
    browser_request_lock = asyncio.Lock()
    async with async_playwright() as playwright:
        browser = await playwright.chromium.launch(headless=True)
        context = await browser.new_context(
            service_workers="block",
            ignore_https_errors=False,
            accept_downloads=False,
        )
        context.set_default_timeout(timeout_ms)

        async def guard_route(route: Any) -> None:
            nonlocal last_browser_request_at, browser_request_count
            request = route.request
            try:
                enforce_scope(request.url, scope_snapshot)
            except ScopeError:
                if len(result.blocked_requests) < 100:
                    result.blocked_requests.append(_safe_url(request.url))
                await route.abort("blockedbyclient")
                return
            async with browser_request_lock:
                if browser_request_count >= max_browser_requests:
                    if len(result.blocked_requests) < 100:
                        result.blocked_requests.append(
                            "request-budget-exhausted:" + _safe_url(request.url)
                        )
                    await route.abort("blockedbyclient")
                    return
                loop = asyncio.get_running_loop()
                if last_browser_request_at is not None:
                    elapsed = loop.time() - last_browser_request_at
                    await asyncio.sleep(
                        max(0.0, 60 / scope_snapshot.request_rate_per_minute - elapsed)
                    )
                last_browser_request_at = loop.time()
                browser_request_count += 1
            if len(result.requests) < 500:
                result.requests.append({
                    "url": _safe_url(request.url),
                    "method": request.method,
                    "resource_type": request.resource_type,
                    "headers": _safe_header_snapshot(await request.all_headers()),
                })
            await route.continue_()

        await context.route("**/*", guard_route)
        page = await context.new_page()
        def record_response(response: Any) -> None:
            if len(result.responses) < 250:
                headers = response.headers
                result.responses.append({
                    "url": _safe_url(response.url),
                    "status": response.status,
                    "headers": _safe_header_snapshot(headers),
                })
                path = urlsplit(response.url).path.lower()
                content_type = headers.get("content-type", "").lower()
                if ("json" in content_type or path.startswith(("/api/", "/graphql", "/rest/"))
                        or "/openapi" in path or "/swagger" in path):
                    if len(result.api_endpoints) < 500:
                        result.api_endpoints.add(_safe_url(response.url))

        page.on("response", record_response)

        try:
            if login:
                required = {"username_selector", "password_selector", "submit_selector",
                            "username", "password"}
                if not required.issubset(login) or len(login["username"]) > 512 or len(login["password"]) > 1024:
                    raise ValueError("Login configuration is incomplete or exceeds limits")
                result.login_attempted = True
                await page.goto(target_origin, wait_until="domcontentloaded", timeout=timeout_ms)
                await page.locator(login["username_selector"]).fill(login["username"])
                await page.locator(login["password_selector"]).fill(login["password"])
                await page.locator(login["submit_selector"]).click()
                await page.wait_for_timeout(300)
                if login.get("success_selector"):
                    try:
                        await page.locator(login["success_selector"]).wait_for(
                            state="visible", timeout=min(timeout_ms, 5_000)
                        )
                        result.login_success = True
                    except Exception:
                        result.login_success = False
                else:
                    # Without an explicit post-login marker, do not claim authentication succeeded.
                    result.login_success = None
                # Credentials are not copied into result, logs, traces, or storage state.
            while queue and len(seen) < max_pages:
                url, depth = queue.popleft()
                if depth > max_depth or url in seen:
                    continue
                enforce_scope(url, scope_snapshot)
                seen.add(url)
                try:
                    await page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
                    result.visited_pages.append(_safe_url(page.url))
                    dom_metadata = await page.evaluate(
                        """() => ({
                            inline_handler_count: Array.from(document.querySelectorAll("*"))
                                .reduce((count, node) => count + Array.from(node.attributes)
                                    .filter((attr) => attr.name.toLowerCase().startsWith("on")).length, 0),
                            javascript_url_count: Array.from(document.querySelectorAll(
                                'a[href^="javascript:" i], area[href^="javascript:" i], form[action^="javascript:" i]'
                            )).length
                        })"""
                    )
                    if len(result.dom_security_findings) < 200:
                        result.dom_security_findings.extend(
                            _analyze_dom_security_metadata(dom_metadata, _safe_url(page.url))
                        )
                    raw_forms = await page.locator("form").evaluate_all(
                        """(forms) => forms.slice(0, 50).map((form) => ({
                            action: form.action || location.href,
                            method: (form.method || "get").toLowerCase(),
                            field_names: Array.from(form.elements).slice(0, 100)
                                .map((field) => field.name || field.id || ""),
                            field_types: Array.from(form.elements).slice(0, 100)
                                .map((field) => field.type || "")
                        }))"""
                    )
                    for form in raw_forms:
                        try:
                            enforce_scope(form["action"], scope_snapshot)
                        except ScopeError:
                            continue
                        if len(result.form_observations) < 100:
                            result.form_observations.append({
                                "page": _safe_url(page.url),
                                "action": _safe_url(form["action"]),
                                **_classify_form_metadata(form),
                            })
                    for link in await page.locator("a[href]").evaluate_all(
                        "(nodes) => nodes.map((n) => n.href).slice(0, 100)"
                    ):
                        try:
                            enforce_scope(link, scope_snapshot)
                        except ScopeError:
                            continue
                        if link not in seen and all(queued_url != link for queued_url, _ in queue):
                            if depth < max_depth:
                                queue.append((link, depth + 1))
                    js_metadata = await page.evaluate(
                        """() => ({
                            resources: performance.getEntriesByType('resource')
                                .map((entry) => entry.name).filter((name) => /\\.m?js(?:[?#]|$)/i.test(name)).slice(0, 100),
                            inline_endpoints: Array.from(document.scripts)
                                .filter((script) => !script.src)
                                .flatMap((script) => Array.from(
                                    script.textContent.matchAll(/(?:https?:\\/\\/[^\\s"'\x60<>]+|\\/\\/[^\\s"'\x60<>]+|\\/(?:api|graphql|rest|v[0-9]+)\\/[A-Za-z0-9_./?=&%-]+)/g)
                                ).map((match) => match[0])).slice(0, 200)
                        })"""
                    )
                    for script_url in js_metadata.get("resources", []):
                        try:
                            enforce_scope(script_url, scope_snapshot)
                        except ScopeError:
                            continue
                        if len(result.javascript_resources) < 500:
                            result.javascript_resources.add(_safe_url(script_url))
                    for endpoint in js_metadata.get("inline_endpoints", []):
                        candidate = endpoint if endpoint.startswith("http") else (
                            urlsplit(page.url).scheme + "://" + urlsplit(page.url).netloc + endpoint
                        )
                        try:
                            enforce_scope(candidate, scope_snapshot)
                        except ScopeError:
                            continue
                        if len(result.javascript_endpoints) < 500:
                            result.javascript_endpoints.add(_safe_url(candidate))
                    resources = await page.evaluate(
                        "() => performance.getEntriesByType('resource').map((e) => e.name).slice(0, 250)"
                    )
                    for resource in resources:
                        try:
                            enforce_scope(resource, scope_snapshot)
                        except ScopeError:
                            continue
                        if urlsplit(resource).path and len(result.discovered_endpoints) < 1000:
                            result.discovered_endpoints.add(_safe_url(resource))
                except Exception as exc:  # browser errors are recorded without leaking page content
                    result.responses.append({
                        "url": _safe_url(url), "error": type(exc).__name__,
                    })
            for item in (replay_requests or [])[:10]:
                try:
                    async with browser_request_lock:
                        if browser_request_count >= max_browser_requests:
                            replay_results.append({
                                "url": _safe_url(str(item.get("url", ""))),
                                "error": "RequestBudgetExceeded",
                            })
                            continue
                        loop = asyncio.get_running_loop()
                        if last_browser_request_at is not None:
                            elapsed = loop.time() - last_browser_request_at
                            await asyncio.sleep(
                                max(0.0, 60 / scope_snapshot.request_rate_per_minute - elapsed)
                            )
                        last_browser_request_at = loop.time()
                        browser_request_count += 1
                    replay_results.append(await replay_request(
                        context,
                        url=item["url"],
                        method=item.get("method", "GET"),
                        scope_snapshot=scope_snapshot,
                        query_changes=item.get("query_changes"),
                        headers=item.get("headers"),
                    ))
                except (ScopeError, ValueError) as exc:
                    replay_results.append({
                        "url": _safe_url(str(item.get("url", ""))),
                        "error": type(exc).__name__,
                    })
        finally:
            try:
                cookie_metadata = [
                    {
                        "name": cookie.get("name", "")[:256],
                        "domain": cookie.get("domain", "")[:256],
                        "path": cookie.get("path", "")[:256],
                        "expires": cookie.get("expires"),
                        "http_only": bool(cookie.get("httpOnly")),
                        "secure": bool(cookie.get("secure")),
                        "same_site": cookie.get("sameSite"),
                    }
                    for cookie in await context.cookies()
                ]
            finally:
                await context.close()
                await browser.close()

    return {
        "visited_pages": result.visited_pages,
        "crawl_max_depth": max_depth,
        "crawl_depth_enforced": True,
        "discovered_endpoints": sorted(result.discovered_endpoints),
        "api_endpoints": sorted(result.api_endpoints),
        "javascript_resources": sorted(result.javascript_resources),
        "javascript_endpoints": sorted(result.javascript_endpoints),
        "requests": result.requests[:500],
        "browser_request_count": browser_request_count,
        "browser_request_budget": max_browser_requests,
        "responses": result.responses[:500],
        "blocked_requests": result.blocked_requests[:100],
        "login_attempted": result.login_attempted,
        "login_success": result.login_success,
        "authenticated_context_confirmed": result.login_success is True,
        "form_observations": result.form_observations[:100],
        "dom_security_findings": result.dom_security_findings[:200],
        "cookies_observed": cookie_metadata[:100],
        "cookie_security_findings": _analyze_cookie_metadata(
            cookie_metadata, https_origin=urlsplit(target_origin).scheme == "https",
        ),
        "response_header_findings": _analyze_response_security_headers(result.responses),
        "replay_results": replay_results,
        "cookie_values_exposed": False,
        "session_persisted": False,
        "limitations": [
            "Only in-scope browser requests are allowed; off-scope redirects and subresources are blocked.",
            "No destructive form submission or state-changing request replay is performed.",
            "Credentials and session cookies are ephemeral and are not returned or persisted.",
        ],
    }
