"""Safe session-cookie review and provisioned-principal authorization comparisons."""
from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping
from http.cookies import SimpleCookie
from typing import Any


def review_session_cookie(set_cookie: str) -> list[dict[str, Any]]:
    """Inspect cookie attributes without returning or persisting the cookie value."""
    if not isinstance(set_cookie, str) or len(set_cookie) > 8192:
        raise ValueError("Set-Cookie header is missing or oversized")
    cookie = SimpleCookie()
    try:
        cookie.load(set_cookie)
    except Exception as exc:
        raise ValueError("Set-Cookie header could not be parsed") from exc
    findings: list[dict[str, Any]] = []
    if not cookie:
        raise ValueError("No cookie was found")
    for name, morsel in cookie.items():
        attrs = {
            "secure": bool(morsel["secure"]),
            "httponly": bool(morsel["httponly"]),
            "samesite": morsel["samesite"].lower(),
            "domain_present": bool(morsel["domain"]),
            "path": morsel["path"] or "",
            "max_age": morsel["max-age"] or "",
        }
        if not attrs["secure"]:
            findings.append({"rule_id": "ZY-SESSION-SECURE-001", "technique_id": 19,
                "title": "Session cookie lacks Secure", "severity": "high",
                "confidence": .96, "status": "potential", "evidence": {"cookie_name": name[:80]},
                "remediation": "Set Secure on session cookies and serve the application over HTTPS."})
        if not attrs["httponly"]:
            findings.append({"rule_id": "ZY-SESSION-HTTPONLY-001", "technique_id": 19,
                "title": "Session cookie lacks HttpOnly", "severity": "medium",
                "confidence": .95, "status": "potential", "evidence": {"cookie_name": name[:80]},
                "remediation": "Set HttpOnly on session cookies to reduce script access."})
        if attrs["samesite"] not in {"strict", "lax"}:
            findings.append({"rule_id": "ZY-SESSION-SAMESITE-001", "technique_id": 3,
                "title": "Session cookie has no explicit protective SameSite policy",
                "severity": "medium", "confidence": .82,
                "evidence": {"cookie_name": name[:80], "samesite": attrs["samesite"] or "missing"},
                "remediation": "Set SameSite=Lax or Strict and retain CSRF tokens for sensitive cookie-authenticated actions.",
                "status": "potential"})
        if attrs["path"] not in {"", "/"}:
            # Narrow paths can be correct; report only as review context, not a finding.
            continue
        if attrs["max_age"].isdigit() and int(attrs["max_age"]) > 2_592_000:
            findings.append({"rule_id": "ZY-SESSION-LIFETIME-001", "technique_id": 19,
                "title": "Session cookie lifetime exceeds 30 days", "severity": "medium",
                "confidence": .78, "status": "potential", "evidence": {"cookie_name": name[:80],
                "max_age_seconds": int(attrs["max_age"])},
                "remediation": "Use short session lifetimes and rotate sessions after authentication or privilege changes."})
    return findings


async def compare_privilege_boundary(
    *, fetch_access: Callable[[str, str], Awaitable[Mapping[str, Any]]],
    principals: Mapping[str, bool], resource: str,
) -> dict[str, Any]:
    """Compare pre-provisioned identities against an explicit expected allow/deny matrix."""
    if not 2 <= len(principals) <= 10:
        raise ValueError("Between two and ten provisioned test principals are required")
    if not resource.startswith("/") or resource.startswith("//") or ".." in resource.split("/"):
        raise ValueError("Resource must be a normalized relative path")
    if any(not isinstance(identity, str) or not identity or len(identity) > 128
           for identity in principals):
        raise ValueError("Principal identifiers must be non-empty bounded strings")
    observations: list[dict[str, Any]] = []
    mismatches = 0
    for identity, expected_allowed in principals.items():
        response = await fetch_access(identity, resource)
        observed_allowed = response.get("authorized") is True
        mismatch = observed_allowed != expected_allowed
        mismatches += int(mismatch)
        observations.append({
            "principal_fingerprint": __import__("hashlib").sha256(identity.encode()).hexdigest()[:16],
            "expected_allowed": expected_allowed,
            "observed_allowed": observed_allowed,
            "policy_mismatch": mismatch,
            "http_status": response.get("status") if isinstance(response.get("status"), int) else None,
        })
    return {
        "resource": resource,
        "principal_count": len(principals),
        "policy_mismatches": mismatches,
        "outcome": "policy_mismatch_observed" if mismatches else "no_policy_mismatch_observed",
        "observations": observations,
        "status": "potential",
        "note": "Results depend on the caller-supplied expected access matrix; no privilege changes or write requests are performed.",
    }
