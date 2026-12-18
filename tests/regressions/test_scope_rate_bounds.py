# Regression test added in PR #31.
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from zyron_api.policy.scope import ScopeRequest


def test_scope_rejects_rate_above_policy_limit() -> None:
    with pytest.raises(ValidationError):
        ScopeRequest(
            authorization={
                "authorization_ref": "AUTH-TEST-003",
                "authorized_by": "owner@example.test",
                "confirmed": True,
                "valid_until": datetime.now(UTC) + timedelta(days=1),
            },
            targets=[{"origin": "https://example.test"}],
            allowed_test_categories=["passive"],
            request_rate_per_minute=121,
        )
