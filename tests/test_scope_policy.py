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



def test_snapshot_identity_is_bound_to_authenticated_owner() -> None:
    request = make_request()
    now = datetime(2026, 12, 7, tzinfo=UTC)
    first = create_scope_snapshot(request, owner_id="user-a", now=now)
    second = create_scope_snapshot(request, owner_id="user-b", now=now)

    assert first.owner_id == "user-a"
    assert second.owner_id == "user-b"
    assert first.snapshot_id != second.snapshot_id

def test_snapshot_rejects_empty_owner() -> None:
    with pytest.raises(ScopeError, match="owner"):
        create_scope_snapshot(make_request(), owner_id=" ")

def test_snapshot_rejects_overlong_owner() -> None:
    with pytest.raises(ScopeError, match="owner"):
        create_scope_snapshot(make_request(), owner_id="u" * 201)

def test_snapshot_identity_is_stable_for_fixed_owner_and_time() -> None:
    now = datetime(2026, 12, 7, tzinfo=UTC)
    request = make_request()
    one = create_scope_snapshot(request, owner_id="owner-1", now=now)
    two = create_scope_snapshot(request, owner_id="owner-1", now=now)
    assert one.snapshot_id == two.snapshot_id

def test_snapshot_identity_changes_between_owners() -> None:
    now = datetime(2026, 12, 7, tzinfo=UTC)
    request = make_request()
    assert create_scope_snapshot(request, owner_id="owner-1", now=now).snapshot_id != create_scope_snapshot(request, owner_id="owner-2", now=now).snapshot_id

def test_origin_normalization_lowercases_scheme_and_hostname() -> None:
    request = ScopeRequest(authorization=make_request().authorization, targets=[{"origin":"HTTPS://Example.TEST"}], allowed_test_categories=["passive"])
    assert request.targets[0].origin == "https://example.test"

def test_origin_normalization_removes_default_https_port() -> None:
    request = ScopeRequest(authorization=make_request().authorization, targets=[{"origin":"https://example.test:443/"}], allowed_test_categories=["passive"])
    assert request.targets[0].origin == "https://example.test"

def test_snapshot_rejects_duplicate_target_origins() -> None:
    request = make_request()
    duplicated = ScopeRequest(authorization=request.authorization, targets=[{"origin":"https://example.test"}, {"origin":"https://example.test/"}], allowed_test_categories=["passive"])
    with pytest.raises(ValidationError, match="Duplicate"):
        create_scope_snapshot(duplicated, owner_id="owner-1")

def test_scope_request_rejects_duplicate_categories() -> None:
    request = make_request()
    with pytest.raises(ValidationError, match="Duplicate test categories"):
        ScopeRequest(authorization=request.authorization, targets=request.targets, allowed_test_categories=["passive", " PASSIVE "])

def test_authorization_rejects_naive_expiry_timestamp() -> None:
    request = make_request()
    with pytest.raises(ValidationError, match="timezone"):
        ScopeRequest(authorization={"authorization_ref":"AUTH-NAIVE", "authorized_by":"owner@example.test", "confirmed":True, "valid_until":datetime(2027, 1, 1)}, targets=request.targets, allowed_test_categories=["passive"])

def test_scope_matching_accepts_uppercase_candidate_hostname() -> None:
    snapshot = create_scope_snapshot(make_request())
    assert is_target_in_scope("https://EXAMPLE.TEST/path", snapshot)

def test_scope_matching_allows_paths_and_query_on_authorized_origin() -> None:
    snapshot = create_scope_snapshot(make_request())
    assert is_target_in_scope("https://example.test/a/b?x=1", snapshot)

def test_scope_matching_rejects_embedded_url_credentials() -> None:
    snapshot = create_scope_snapshot(make_request())
    assert not is_target_in_scope("https://user:password@example.test/", snapshot)

@pytest.mark.parametrize("origin", [
    "http://127.0.0.1",
    "http://10.0.0.5",
    "http://192.168.1.1",
    "http://169.254.1.1",
    "http://[::1]",
    "http://[fe80::1]",
])
def test_private_ip_literals_cannot_be_declared_as_authorized_origins(origin: str) -> None:
    request = make_request()
    with pytest.raises(ValidationError, match="Private"):
        ScopeRequest(authorization=request.authorization, targets=[{"origin": origin}], allowed_test_categories=["passive"])


def test_public_ipv6_literal_origin_is_normalized_with_brackets() -> None:
    request = make_request()
    parsed = ScopeRequest(authorization=request.authorization, targets=[{"origin": "https://[2606:4700:4700::1111]:443"}], allowed_test_categories=["passive"])
    assert parsed.targets[0].origin == "https://[2606:4700:4700::1111]"
