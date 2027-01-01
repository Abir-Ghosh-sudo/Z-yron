"""Pure parsers and passive checks for bounded HTTP response metadata.

This module never sends traffic and never stores raw cookie values. It accepts
already bounded response headers from the authorized passive scanner.
"""
from __future__ import annotations

import re
from collections.abc import Iterable

MAX_HEADER_COUNT = 100
MAX_HEADER_VALUE = 2048
TOKEN_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9a-z-]+$")


def normalize_header_name(name: str) -> str:
    """Normalize a valid HTTP field name or reject malformed input."""
    value = name.strip().lower()
    if not value or not TOKEN_RE.fullmatch(value):
        raise ValueError("Invalid HTTP header name")
    return value


def normalize_header_value(value: str) -> str:
    """Trim optional whitespace and reject controls and oversized values."""
    clean = value.strip(" \t")
    if any((ord(char) < 32 and char != "\t") or ord(char) == 127 for char in clean):
        raise ValueError("Invalid control character in HTTP header")
    if len(clean) > MAX_HEADER_VALUE:
        raise ValueError("HTTP header value exceeds configured limit")
    return clean


def parse_header_lines(lines: Iterable[str]) -> dict[str, str]:
    """Parse bounded header lines, preserving each Set-Cookie boundary."""
    headers: dict[str, str] = {}
    count = 0
    for line in lines:
        if not line:
            continue
        count += 1
        if count > MAX_HEADER_COUNT:
            raise ValueError("Too many HTTP response headers")
        if line[:1] in {" ", "\t"} or ":" not in line:
            raise ValueError("Malformed or folded HTTP response header")
        name, value = line.split(":", 1)
        key = normalize_header_name(name)
        clean = normalize_header_value(value)
        if key == "set-cookie" and key in headers:
            headers[key] += "\n" + clean
        elif key in headers:
            headers[key] += ", " + clean
        else:
            headers[key] = clean
    return headers


def cookie_issues(headers: dict[str, str]) -> list[str]:
    """Check cookie flags independently without returning cookie values."""
    raw = headers.get("set-cookie", "")
    if not raw:
        return []
    issues: set[str] = set()
    for cookie in raw.splitlines():
        parts = [part.strip() for part in cookie.split(";")]
        if not parts or not parts[0] or "=" not in parts[0]:
            issues.add("cookie-malformed")
            continue
        attrs = {part.partition("=")[0].strip().lower() for part in parts[1:] if part}
        same_site = next((part.partition("=")[2].strip().lower()
                          for part in parts[1:] if part.lower().startswith("samesite=")), "")
        if "secure" not in attrs:
            issues.add("cookie-missing-secure")
        if "httponly" not in attrs:
            issues.add("cookie-missing-httponly")
        if not same_site:
            issues.add("cookie-missing-samesite")
        if same_site == "none" and "secure" not in attrs:
            issues.add("cookie-samesite-none-without-secure")
        name = parts[0].partition("=")[0]
        if name.startswith("__Secure-") and "secure" not in attrs:
            issues.add("cookie-secure-prefix-invalid")
        if name.startswith("__Host-") and (
            "secure" not in attrs or "domain" in attrs
            or "path=/" not in [part.lower() for part in parts[1:]]
        ):
            issues.add("cookie-host-prefix-invalid")
    return sorted(issues)


def cache_issues(headers: dict[str, str]) -> list[str]:
    """Parse Cache-Control directives instead of substring matching."""
    raw = headers.get("cache-control", "")
    if not raw:
        return ["cache-control-absent"]
    directives = {part.strip().partition("=")[0].lower()
                  for part in raw.split(",") if part.strip()}
    if "public" in directives and ("set-cookie" in headers or "authorization" in headers):
        return ["personalized-response-publicly-cacheable"]
    return []


def csp_issues(headers: dict[str, str]) -> list[str]:
    """Inspect exact CSP directive names and source tokens."""
    raw = headers.get("content-security-policy", "")
    if not raw:
        return ["csp-absent"]
    directives: dict[str, list[str]] = {}
    for item in raw.split(";"):
        parts = item.strip().lower().split()
        if parts:
            directives.setdefault(parts[0], []).extend(parts[1:])
    issues = []
    if "default-src" not in directives:
        issues.append("csp-default-src-absent")
    if any("'unsafe-inline'" in values for values in directives.values()):
        issues.append("csp-unsafe-inline")
    if any("'unsafe-eval'" in values for values in directives.values()):
        issues.append("csp-unsafe-eval")
    return issues


def cors_issues(headers: dict[str, str]) -> list[str]:
    """Assess wildcard CORS and malformed credential combinations."""
    origin = headers.get("access-control-allow-origin", "").strip()
    credentials = headers.get("access-control-allow-credentials", "").strip().lower()
    issues = []
    if origin == "*" and credentials == "true":
        issues.append("cors-wildcard-with-credentials")
    elif origin == "*":
        issues.append("cors-wildcard-origin")
    if credentials and credentials not in {"true", "false"}:
        issues.append("cors-invalid-credentials-value")
    if origin and "," in origin:
        issues.append("cors-multiple-allow-origins")
    return issues


def hsts_issues(headers: dict[str, str], scheme: str) -> list[str]:
    """Validate HSTS max-age syntax and HTTPS applicability."""
    if scheme != "https":
        return []
    raw = headers.get("strict-transport-security", "")
    if not raw:
        return ["hsts-absent"]
    directives: dict[str, str | None] = {}
    for item in raw.split(";"):
        key, sep, value = item.strip().lower().partition("=")
        if key in directives:
            return ["hsts-duplicate-directive"]
        directives[key] = value.strip('"') if sep else None
    if "max-age" not in directives:
        return ["hsts-max-age-absent"]
    value = directives["max-age"]
    if value is None or not value.isdigit():
        return ["hsts-invalid-max-age"]
    if int(value) < 15_552_000:
        return ["hsts-short-max-age"]
    return []


def referrer_policy_issues(headers: dict[str, str]) -> list[str]:
    """Validate supported Referrer-Policy tokens conservatively."""
    raw = headers.get("referrer-policy", "").lower()
    if not raw:
        return ["referrer-policy-absent"]
    tokens = [item.strip() for item in raw.split(",") if item.strip()]
    valid = {"no-referrer", "no-referrer-when-downgrade", "origin",
             "origin-when-cross-origin", "same-origin", "strict-origin",
             "strict-origin-when-cross-origin", "unsafe-url"}
    if not tokens or any(token not in valid for token in tokens):
        return ["referrer-policy-invalid"]
    if tokens[-1] in {"unsafe-url", "no-referrer-when-downgrade"}:
        return ["referrer-policy-weak"]
    return []


def permissions_policy_issues(headers: dict[str, str]) -> list[str]:
    """Flag absent and wildcard Permissions-Policy declarations."""
    raw = headers.get("permissions-policy", "").lower()
    if not raw:
        return ["permissions-policy-absent"]
    if re.search(r"=\s*\(\s*\*\s*\)", raw):
        return ["permissions-policy-wildcard"]
    return []


def server_disclosure(headers: dict[str, str]) -> list[str]:
    """Return disclosed header names only, never their values."""
    return [name for name in ("server", "x-powered-by", "x-aspnet-version")
            if headers.get(name)]


def status_issues(status_code: int) -> list[str]:
    """Classify status codes as informational observations, not vulnerabilities."""
    if not 100 <= status_code <= 599:
        return ["http-invalid-status"]
    if status_code >= 500:
        return ["http-server-error"]
    if status_code in {401, 403}:
        return ["http-access-restricted"]
    return []


def duplicate_security_headers(lines: Iterable[str]) -> list[str]:
    """Identify repeated security-sensitive fields before values are merged."""
    watched = {"content-security-policy", "strict-transport-security",
               "access-control-allow-origin", "x-frame-options"}
    seen: set[str] = set()
    duplicates: set[str] = set()
    for line in lines:
        if ":" not in line:
            continue
        name = line.split(":", 1)[0].strip().lower()
        if name in watched and name in seen:
            duplicates.add(name)
        seen.add(name)
    return sorted(duplicates)


def missing_security_headers(headers: dict[str, str], scheme: str) -> list[str]:
    """List absent baseline headers, excluding HSTS on cleartext HTTP."""
    required = ["content-security-policy", "x-content-type-options",
                "x-frame-options", "referrer-policy", "permissions-policy"]
    if scheme == "https":
        required.insert(0, "strict-transport-security")
    return [name for name in required if name not in headers]


def frame_protection_issues(headers: dict[str, str]) -> list[str]:
    """Assess anti-framing policy without loading or rendering the response body."""
    x_frame = headers.get("x-frame-options", "").strip().lower()
    directives: dict[str, list[str]] = {}
    for item in headers.get("content-security-policy", "").split(";"):
        parts = item.strip().lower().split()
        if parts:
            directives.setdefault(parts[0], []).extend(parts[1:])
    ancestors = directives.get("frame-ancestors")
    if x_frame == "allowall":
        return ["clickjacking-x-frame-options-allowall"]
    if ancestors and "*" in ancestors:
        return ["clickjacking-frame-ancestors-wildcard"]
    if not x_frame and not ancestors:
        return ["clickjacking-frame-protection-absent"]
    return []


def issue_technique_id(issue: str) -> int | None:
    """Map passive HTTP observations to conservative catalogue technique IDs."""
    if issue.startswith("cors-"):
        return 23
    if issue.startswith("cookie-"):
        return 19
    if issue in {"dom-inline-event-handler", "dom-javascript-url"}:
        return 2
    if issue.startswith("clickjacking-") or issue == "duplicate-security-header:x-frame-options":
        return 24
    if issue == "public-api-schema":
        return 40
    if issue == "personalized-response-publicly-cacheable":
        return 40
    if issue in {"server", "x-powered-by", "x-aspnet-version"}:
        return 40
    return None


def assessment_issues(headers: dict[str, str], scheme: str, status_code: int) -> list[str]:
    """Aggregate passive checks into stable, de-duplicated issue identifiers."""
    checks = (server_disclosure(headers) + cookie_issues(headers)
              + cache_issues(headers) + csp_issues(headers)
              + cors_issues(headers) + hsts_issues(headers, scheme)
              + referrer_policy_issues(headers)
              + permissions_policy_issues(headers)
              + frame_protection_issues(headers) + status_issues(status_code))
    return sorted(set(checks))


def safe_evidence_headers(headers: dict[str, str]) -> list[str]:
    """Return names of recognized present security headers only."""
    names = ("strict-transport-security", "content-security-policy",
             "x-content-type-options", "x-frame-options",
             "referrer-policy", "permissions-policy")
    return sorted(name for name in names if name in headers)


def parse_status_line(line: str) -> tuple[str, int]:
    """Parse an HTTP status line and reject malformed protocol/status fields."""
    parts = line.split(" ", 2)
    if len(parts) < 2 or parts[0] not in {"HTTP/1.0", "HTTP/1.1"}:
        raise ValueError("Malformed HTTP status line")
    if len(parts[1]) != 3 or not parts[1].isdigit():
        raise ValueError("Malformed HTTP status code")
    code = int(parts[1])
    if not 100 <= code <= 599:
        raise ValueError("HTTP status code out of range")
    return parts[0], code


def response_header_size(lines: Iterable[str]) -> int:
    """Calculate encoded response header bytes with CRLF framing."""
    return sum(len(line.encode("iso-8859-1", errors="strict")) + 2 for line in lines) + 2
