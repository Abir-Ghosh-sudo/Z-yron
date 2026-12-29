"""Regression tests for safe browser request helpers."""
from __future__ import annotations

import pytest

from zyron_api.scans.browser_agent import (
    _safe_header_snapshot,
    _safe_url,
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
