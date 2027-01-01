"""Regression tests for safe browser request helpers."""
from __future__ import annotations

import pytest

from zyron_api.scans.browser_agent import (
    _safe_header_snapshot,
    _safe_url,
    _classify_form_metadata,
    _analyze_cookie_metadata,
    _analyze_response_security_headers,
    _analyze_dom_security_metadata,
    mutate_query,
    validate_replay_method,
)


@pytest.mark.parametrize("method", ["GET", "HEAD", "OPTIONS", "get"])
def test_replay_allows_only_idempotent_methods(method: str) -> None:
    assert validate_replay_method(method) == method.upper()


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "TRACE", "CONNECT"])
def test_replay_rejects_state_changing_or_unsafe_methods(method: str) -> None:
    with pytest.raises(ValueError, match="Only GET"):
        validate_replay_method(method)


def test_query_mutation_replaces_existing_parameter_and_preserves_others() -> None:
    mutated = mutate_query(
        "https://example.test/items?page=1&sort=name",
        {"page": "2", "debug": "true"},
    )
    assert mutated == "https://example.test/items?sort=name&page=2&debug=true"


def test_query_mutation_can_remove_a_parameter() -> None:
    assert mutate_query(
        "https://example.test/path?a=1&b=2", {"a": None}
    ) == "https://example.test/path?b=2"


def test_query_mutation_rejects_non_http_urls() -> None:
    with pytest.raises(ValueError, match="HTTP"):
        mutate_query("file:///etc/passwd", {"x": "1"})


def test_query_mutation_is_bounded() -> None:
    with pytest.raises(ValueError, match="12"):
        mutate_query("https://example.test/", {str(i): "x" for i in range(13)})



def test_safe_url_redacts_sensitive_query_parameters() -> None:
    safe = _safe_url(
        "https://example.test/callback?state=abc&access_token=secret&code=123&view=compact"
    )
    assert "secret" not in safe
    assert "123" not in safe
    assert "access_token=%5BREDACTED%5D" in safe
    assert "code=%5BREDACTED%5D" in safe
    assert "view=compact" in safe
    assert "#" not in safe



def test_safe_header_snapshot_removes_credential_and_api_key_headers() -> None:
    safe = _safe_header_snapshot({
        "content-type": "application/json",
        "Authorization": "Bearer hidden",
        "X-API-Key": "hidden",
        "X-Session-Token": "hidden",
        "Set-Cookie": "sid=hidden",
    })
    assert safe == {"content-type": "application/json"}



def test_form_metadata_flags_post_without_csrf_field_name() -> None:
    result = _classify_form_metadata({
        "method": "post",
        "field_names": ["email", "password"],
        "field_types": ["email", "password"],
    })
    assert result == {
        "method": "post",
        "has_password_field": True,
        "has_csrf_field_name": False,
        "review_required": True,
    }


def test_form_metadata_recognizes_csrf_field_without_exposing_values() -> None:
    result = _classify_form_metadata({
        "method": "post",
        "field_names": ["email", "csrf_token"],
        "field_types": ["email", "hidden"],
    })
    assert result["has_csrf_field_name"] is True
    assert result["review_required"] is False
    assert "value" not in result



def test_cookie_security_analysis_never_exposes_cookie_values() -> None:
    findings = _analyze_cookie_metadata([{
        "name": "sessionid",
        "value": "must-not-appear",
        "secure": False,
        "http_only": False,
        "same_site": "",
    }])
    assert findings == [{
        "cookie_name": "sessionid",
        "issues": [
            "httponly-attribute-absent",
            "samesite-attribute-absent",
            "secure-attribute-absent",
        ],
        "review_required": True,
    }]
    assert "must-not-appear" not in str(findings)


def test_cookie_samesite_none_requires_secure() -> None:
    findings = _analyze_cookie_metadata([{
        "name": "cross-site",
        "secure": False,
        "http_only": True,
        "same_site": "None",
    }])
    assert findings[0]["issues"] == ["samesite-none-without-secure", "secure-attribute-absent"]


def test_response_header_analysis_is_bounded_and_marks_review() -> None:
    findings = _analyze_response_security_headers([{
        "url": "https://staging.example.test/account",
        "headers": {"x-content-type-options": "nosniff"},
    }])
    assert findings == [{
        "url": "https://staging.example.test/account",
        "missing_headers": [
            "content-security-policy", "referrer-policy", "strict-transport-security",
        ],
        "review_required": True,
    }]



def test_http_cookie_analysis_does_not_require_secure_attribute() -> None:
    findings = _analyze_cookie_metadata([{
        "name": "staging-cookie",
        "secure": False,
        "http_only": True,
        "same_site": "Lax",
    }], https_origin=False)
    assert findings == []



def test_dom_security_metadata_reports_review_signals_without_payloads() -> None:
    findings = _analyze_dom_security_metadata({
        "inline_handler_count": 2,
        "javascript_url_count": 1,
    }, "https://staging.example.test/")
    assert findings == [
        {
            "type": "inline-event-handlers-present",
            "page": "https://staging.example.test/",
            "count": 2,
            "review_required": True,
        },
        {
            "type": "javascript-url-attributes-present",
            "page": "https://staging.example.test/",
            "count": 1,
            "review_required": True,
        },
    ]


def test_dom_security_metadata_ignores_invalid_counts() -> None:
    assert _analyze_dom_security_metadata({
        "inline_handler_count": "many",
        "javascript_url_count": None,
    }, "https://staging.example.test/") == []


def test_browser_cookie_and_dom_indicators_are_bounded_review_signals():
    from zyron_api.scans.browser_agent import (
        _analyze_cookie_metadata, _analyze_dom_security_metadata,
    )

    cookies = _analyze_cookie_metadata([
        {"name": "session", "secure": False, "http_only": False, "same_site": None}
    ])
    assert cookies[0]["issues"] == [
        "httponly-attribute-absent", "samesite-attribute-absent", "secure-attribute-absent",
    ]
    dom = _analyze_dom_security_metadata(
        {"inline_handler_count": 2, "javascript_url_count": 1},
        "https://staging.example.test/",
    )
    assert {item["type"] for item in dom} == {
        "inline-event-handlers-present", "javascript-url-attributes-present",
    }
    assert all(item["review_required"] is True for item in dom)
