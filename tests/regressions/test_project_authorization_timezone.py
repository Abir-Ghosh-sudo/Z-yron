# Regression test added in PR #36.
from datetime import datetime, timedelta

import pytest
from pydantic import ValidationError

from zyron_api.projects.models import AuthorizationAttestation


def test_authorization_attestation_rejects_naive_expiry() -> None:
    with pytest.raises(ValidationError):
        AuthorizationAttestation(
            authorization_ref="AUTH-TEST-005",
            authorized_by="owner@example.test",
            valid_until=datetime.now() + timedelta(days=1),
            confirm_authority=True,
        )
