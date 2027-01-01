import pytest

from zyron_api.scans import http_assessment as http


def test_header_parser_normalizes_names_and_preserves_cookie_boundaries():
    parsed = http.parse_header_lines([
        "Content-Type: text/plain",
        "Set-Cookie: a=1; Secure",
        "Set-Cookie: b=2; HttpOnly",
    ])
    assert parsed["content-type"] == "text/plain"
    assert parsed["set-cookie"] == "a=1; Secure\nb=2; HttpOnly"


def test_header_parser_rejects_invalid_field_names():
    with pytest.raises(ValueError, match="header name"):
        http.parse_header_lines(["Bad Header: value"])


def test_header_parser_rejects_control_characters():
    with pytest.raises(ValueError, match="control character"):
        http.parse_header_lines(["X-Test: safe\x01bad"])


def test_header_parser_rejects_obsolete_folded_headers():
    with pytest.raises(ValueError, match="folded"):
        http.parse_header_lines([" folded-value"])


def test_header_parser_enforces_header_count_limit():
    with pytest.raises(ValueError, match="Too many"):
        http.parse_header_lines([f"X-{index}: v" for index in range(http.MAX_HEADER_COUNT + 1)])


def test_status_line_parser_accepts_http11_and_rejects_invalid_status():
    assert http.parse_status_line("HTTP/1.1 204 No Content") == ("HTTP/1.1", 204)
    with pytest.raises(ValueError):
        http.parse_status_line("HTTP/2 200 OK")


def test_cookie_parser_detects_missing_flags_without_disclosing_values():
    issues = http.cookie_issues({"set-cookie": "session=secret; Path=/"})
    assert set(issues) == {"cookie-missing-secure", "cookie-missing-httponly", "cookie-missing-samesite"}
    assert "secret" not in " ".join(issues)


def test_cookie_parser_does_not_match_secure_as_substring():
    issues = http.cookie_issues({"set-cookie": "sid=x; insecure=true; HttpOnly; SameSite=Lax"})
    assert "cookie-missing-secure" in issues


def test_cookie_parser_flags_samesite_none_without_secure():
    issues = http.cookie_issues({"set-cookie": "sid=x; SameSite=None; HttpOnly"})
    assert "cookie-samesite-none-without-secure" in issues


def test_cookie_parser_validates_host_prefix_requirements():
    issues = http.cookie_issues({"set-cookie": "__Host-session=x; Secure; HttpOnly; SameSite=Lax; Path=/"})
    assert "cookie-host-prefix-invalid" not in issues


def test_csp_parser_uses_exact_directive_tokens():
    assert http.csp_issues({"content-security-policy": "default-src 'self'; script-src 'unsafe-inline'"}) == ["csp-unsafe-inline"]
    assert http.csp_issues({"content-security-policy": "default-src 'self'; script-src 'unsafe-inline-ish'"}) == []


def test_cors_parser_reports_invalid_credentials_and_multiple_origins():
    issues = http.cors_issues({
        "access-control-allow-origin": "https://a.example, https://b.example",
        "access-control-allow-credentials": "yes",
    })
    assert set(issues) == {"cors-invalid-credentials-value", "cors-multiple-allow-origins"}


def test_hsts_parser_rejects_duplicate_and_short_max_age():
    assert http.hsts_issues({"strict-transport-security": "max-age=10"}, "https") == ["hsts-short-max-age"]
    assert http.hsts_issues({"strict-transport-security": "max-age=31536000; max-age=1"}, "https") == ["hsts-duplicate-directive"]


def test_browser_dast_indicators_map_to_conservative_techniques():
    from zyron_api.scans.http_assessment import issue_technique_id

    assert issue_technique_id("cookie-secure-attribute-absent") == 19
    assert issue_technique_id("dom-inline-event-handler") == 2
    assert issue_technique_id("dom-javascript-url") == 2
    assert issue_technique_id("cors-wildcard-origin") == 23
    assert issue_technique_id("clickjacking-frame-protection-absent") == 24
