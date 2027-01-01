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


def make_request(
    *, allow_subdomains: bool = False, valid_until: datetime | None = None
) -> ScopeRequest:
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


def test_scope_snapshot_digest_is_bound_to_project_id() -> None:
    from uuid import uuid4

    base = make_request()
    now = datetime(2026, 12, 7, tzinfo=UTC)
    first = create_scope_snapshot(base.model_copy(update={"project_id": uuid4()}), now=now)
    second = create_scope_snapshot(base.model_copy(update={"project_id": uuid4()}), now=now)
    assert first.snapshot_id != second.snapshot_id


def test_scope_snapshot_retains_project_id() -> None:
    from uuid import uuid4

    project_id = uuid4()
    snapshot = create_scope_snapshot(make_request().model_copy(update={"project_id": project_id}))
    assert snapshot.project_id == project_id


def test_duplicate_target_origins_are_rejected() -> None:
    request = make_request()
    duplicate = request.model_copy(update={"targets": [request.targets[0], request.targets[0]]})
    with pytest.raises(ValidationError, match="Duplicate authorized origins"):
        create_scope_snapshot(duplicate)


def test_duplicate_categories_are_rejected() -> None:
    request = make_request()
    payload = request.model_dump(mode="python")
    payload["allowed_test_categories"] = ["passive", "passive"]
    with pytest.raises(ValidationError, match="Duplicate test categories"):
        ScopeRequest.model_validate(payload)


def test_scope_rate_limit_cannot_exceed_upper_bound() -> None:
    request = make_request()
    payload = request.model_dump(mode="python")
    payload["request_rate_per_minute"] = 121
    with pytest.raises(ValidationError):
        ScopeRequest.model_validate(payload)


def test_scope_rate_limit_must_be_positive() -> None:
    request = make_request()
    payload = request.model_dump(mode="python")
    payload["request_rate_per_minute"] = 0
    with pytest.raises(ValidationError):
        ScopeRequest.model_validate(payload)


def test_default_https_port_matches_normalized_origin() -> None:
    snapshot = create_scope_snapshot(make_request())
    assert is_target_in_scope("https://example.test:443/", snapshot)


def test_malformed_target_port_fails_closed() -> None:
    snapshot = create_scope_snapshot(make_request())
    assert not is_target_in_scope("https://example.test:not-a-port/", snapshot)



def test_project_registration_rejects_unregistered_scope_target() -> None:
    from zyron_api.policy.scope import AuthorizedTarget, project_targets_allow_scope

    requested = [AuthorizedTarget(origin="https://other.example.test")]
    registered = [{"origin": "https://example.test", "allow_subdomains": True}]
    assert not project_targets_allow_scope(requested, registered)


def test_project_registration_rejects_subdomain_permission_escalation() -> None:
    from zyron_api.policy.scope import AuthorizedTarget, project_targets_allow_scope

    requested = [AuthorizedTarget(origin="https://example.test", allow_subdomains=True)]
    registered = [{"origin": "https://example.test", "allow_subdomains": False}]
    assert not project_targets_allow_scope(requested, registered)


def test_project_registration_allows_equal_or_narrower_scope() -> None:
    from zyron_api.policy.scope import AuthorizedTarget, project_targets_allow_scope

    registered = [{"origin": "https://example.test", "allow_subdomains": True}]
    exact = [AuthorizedTarget(origin="https://example.test", allow_subdomains=False)]
    same = [AuthorizedTarget(origin="https://example.test", allow_subdomains=True)]
    assert project_targets_allow_scope(exact, registered)
    assert project_targets_allow_scope(same, registered)


def test_discovery_scope_permissions_are_explicit_and_bounded() -> None:
    request = make_request()
    target = request.targets[0].model_copy(update={
        "allow_certificate_transparency": True,
        "allow_recursive_crawl": True,
        "allow_javascript_discovery": True,
        "allowed_service_ports": (8443, 9443),
        "max_crawl_pages": 40,
        "max_crawl_depth": 3,
    })
    snapshot = create_scope_snapshot(
        request.model_copy(update={"targets": [target]}),
    )
    assert snapshot.targets[0].allow_certificate_transparency is True
    assert snapshot.targets[0].allowed_service_ports == (8443, 9443)
    assert snapshot.targets[0].max_crawl_depth == 3


def test_javascript_discovery_requires_recursive_crawl_permission() -> None:
    with pytest.raises(ValidationError, match="requires recursive crawl"):
        from zyron_api.policy.scope import AuthorizedTarget
        AuthorizedTarget(
            origin="https://example.test",
            allow_javascript_discovery=True,
        )


def test_scope_rejects_invalid_or_duplicate_service_ports() -> None:
    from zyron_api.policy.scope import AuthorizedTarget
    with pytest.raises(ValidationError):
        AuthorizedTarget(
            origin="https://example.test",
            allowed_service_ports=(443, 443),
        )
    with pytest.raises(ValidationError):
        AuthorizedTarget(
            origin="https://example.test",
            allowed_service_ports=(70000,),
        )


def test_project_registration_must_cover_every_enhanced_recon_permission() -> None:
    from zyron_api.policy.scope import AuthorizedTarget, project_targets_allow_scope

    requested = AuthorizedTarget(
        origin="https://example.test",
        allow_certificate_transparency=True,
        allow_recursive_crawl=True,
        allow_javascript_discovery=True,
        allowed_service_ports=(8443,),
        max_crawl_pages=30,
        max_crawl_depth=3,
    )
    registered = [{
        "origin": "https://example.test",
        "allow_subdomains": False,
        "allow_certificate_transparency": True,
        "allow_recursive_crawl": True,
        "allow_javascript_discovery": True,
        "allowed_service_ports": [8443, 9443],
        "max_crawl_pages": 40,
        "max_crawl_depth": 3,
    }]
    assert project_targets_allow_scope([requested], registered)
    assert not project_targets_allow_scope(
        [requested], [{**registered[0], "allow_javascript_discovery": False}],
    )
    assert not project_targets_allow_scope(
        [requested], [{**registered[0], "allowed_service_ports": [9443]}],
    )
    assert not project_targets_allow_scope(
        [requested], [{**registered[0], "max_crawl_pages": 20}],
    )
