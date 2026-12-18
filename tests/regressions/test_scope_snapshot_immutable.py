# Regression test added in PR #32.
from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError

from zyron_api.policy.scope import ScopeRequest, create_scope_snapshot


def test_scope_snapshot_cannot_be_mutated_after_creation() -> None:
    request = ScopeRequest(
        authorization={
            "authorization_ref": "AUTH-TEST-004",
            "authorized_by": "owner@example.test",
            "confirmed": True,
            "valid_until": datetime.now(UTC) + timedelta(days=1),
        },
        targets=[{"origin": "https://example.test"}],
        allowed_test_categories=["passive"],
    )
    snapshot = create_scope_snapshot(request)

    with pytest.raises(ValidationError):
        snapshot.request_rate_per_minute = 120
