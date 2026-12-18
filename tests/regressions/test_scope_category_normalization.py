# Regression test added in PR #30.
from datetime import UTC, datetime, timedelta

from zyron_api.policy.scope import ScopeRequest


def test_scope_categories_are_trimmed_and_lowercased() -> None:
    request = ScopeRequest(
        authorization={
            "authorization_ref": "AUTH-TEST-002",
            "authorized_by": "owner@example.test",
            "confirmed": True,
            "valid_until": datetime.now(UTC) + timedelta(days=1),
        },
        targets=[{"origin": "https://example.test"}],
        allowed_test_categories=[" Passive ", "HEADERS"],
    )

    assert request.allowed_test_categories == ["passive", "headers"]
