# Regression test added in PR #29.
from datetime import UTC, datetime, timedelta

from zyron_api.policy.scope import (
    AuthorizationDeclaration,
    ScopeRequest,
    create_scope_snapshot,
    is_target_in_scope,
)


def test_target_with_invalid_port_is_out_of_scope() -> None:
    request = ScopeRequest(
        authorization=AuthorizationDeclaration(
            authorization_ref="AUTH-TEST-001",
            authorized_by="owner@example.test",
            confirmed=True,
            valid_until=datetime.now(UTC) + timedelta(days=1),
        ),
        targets=[{"origin": "https://example.test"}],
        allowed_test_categories=["passive"],
    )
    snapshot = create_scope_snapshot(request)

    assert not is_target_in_scope("https://example.test:invalid/", snapshot)
