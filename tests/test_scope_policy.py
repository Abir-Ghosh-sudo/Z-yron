from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from zyron_api.policy.scope import (
    ScopeError,
    ScopeRequest,
    create_scope_snapshot,
    enforce_scope,
    is_target_in_scope,
)



def make_request(*, allow_subdomains: bool = False, valid_until: datetime | None = None) -> ScopeRequest:
    return ScopeRequest(
        authorization={
            "authorization_ref": "AUTH-2026-001",
            "authorized_by": "security-owner@example.test",
            "confirmed": True,
            "valid_until": valid_until or datetime.now(UTC) + timedelta(days=1),
        },
        targets=[{"origin": "https://example.test", "allow_subdomains": allow_subdomains}],
        allowed_test_categories=["headers", "passive"],
    )



def test_snapshot_is_created_and_stable_for_same_scope() -> None:
    request = make_request()
    now = datetime(2026, 12, 7, tzinfo=UTC)
    first = create_scope_snapshot(request, now=now)
    second = create_scope_snapshot(request, now=now)

    assert first.snapshot_id == second.snapshot_id
    assert first.destructive_testing is False
    assert first.targets[0].origin == "https://example.test"



def test_exact_origin_is_in_scope() -> None:
    snapshot = create_scope_snapshot(make_request())
    assert is_target_in_scope("https://example.test/login", snapshot)



def test_subdomains_are_excluded_by_default() -> None:
    snapshot = create_scope_snapshot(make_request())
    assert not is_target_in_scope("https://api.example.test/", snapshot)



def test_explicit_subdomain_permission_is_honored() -> None:
    snapshot = create_scope_snapshot(make_request(allow_subdomains=True))
    assert is_target_in_scope("https://api.example.test/", snapshot)
    assert not is_target_in_scope("https://notexample.test/", snapshot)



def test_scheme_and_port_must_match() -> None:
    snapshot = create_scope_snapshot(make_request())
    assert not is_target_in_scope("http://example.test/", snapshot)
    assert not is_target_in_scope("https://example.test:8443/", snapshot)



def test_out_of_scope_target_fails_closed() -> None:
    snapshot = create_scope_snapshot(make_request())
    with pytest.raises(ScopeError):
        enforce_scope("https://outside.test/", snapshot)



def test_expired_authorization_is_rejected() -> None:
    expired = datetime.now(UTC) - timedelta(minutes=1)
    with pytest.raises(ScopeError, match="expired"):
        create_scope_snapshot(make_request(valid_until=expired))



@pytest.mark.parametrize(
    "origin",
    [
        "ftp://example.test",
        "https://user:password@example.test",
        "https://example.test/path",
        "https://example.test?query=1",
        "*.example.test",
    ],
)
def test_invalid_origin_declarations_are_rejected(origin: str) -> None:
    with pytest.raises(ValidationError):
        ScopeRequest(
            authorization={
                "authorization_ref": "AUTH-2026-001",
                "authorized_by": "security-owner@example.test",
                "confirmed": True,
                "valid_until": datetime.now(UTC) + timedelta(days=1),
            },
            targets=[{"origin": origin}],
            allowed_test_categories=["passive"],
        )



def test_candidate_urls_with_embedded_credentials_are_out_of_scope() -> None:
    snapshot = create_scope_snapshot(make_request())
    assert not is_target_in_scope("https://user:pass@example.test/private", snapshot)



@pytest.mark.parametrize(
    "target",
    [
        "ftp://example.test/",
        "https:///missing-host",
        "//example.test/path",
        "https://outside.test/",
    ],
)
def test_non_http_or_unlisted_candidate_urls_are_out_of_scope(target: str) -> None:
    snapshot = create_scope_snapshot(make_request())
    assert not is_target_in_scope(target, snapshot)



def test_duplicate_authorized_origins_are_rejected() -> None:
    request = make_request()
    payload = request.model_dump()
    payload["targets"] = [
        {"origin": "https://example.test"},
        {"origin": "https://example.test/"},
    ]

    with pytest.raises(ValidationError, match="Duplicate authorized origins"):
        ScopeRequest.model_validate(payload)



def test_default_http_port_is_normalized_for_scope_matching() -> None:
    snapshot = create_scope_snapshot(
        ScopeRequest(
            authorization=make_request().authorization,
            targets=[{"origin": "http://example.test:80"}],
            allowed_test_categories=["passive"],
        )
    )

    assert is_target_in_scope("http://example.test/", snapshot)
    assert is_target_in_scope("http://example.test:80/health", snapshot)
    assert not is_target_in_scope("https://example.test/", snapshot)
