import pytest

from zyron_api.security_testing.identity_checks import (
    compare_privilege_boundary,
    review_session_cookie,
)


def test_session_cookie_flags_are_reviewed_without_exposing_value():
    findings = review_session_cookie("sessionid=secret-value; Path=/; SameSite=None")
    ids = {item["rule_id"] for item in findings}
    assert "ZY-SESSION-SECURE-001" in ids
    assert "ZY-SESSION-HTTPONLY-001" in ids
    assert "ZY-SESSION-SAMESITE-001" in ids
    assert all("secret-value" not in repr(item) for item in findings)


def test_session_cookie_rejects_invalid_input():
    with pytest.raises(ValueError):
        review_session_cookie("")


@pytest.mark.asyncio
async def test_privilege_boundary_compares_provisioned_principals_to_expected_policy():
    async def fetch(identity, resource):
        return {"authorized": identity == "admin", "status": 200 if identity == "admin" else 403}

    result = await compare_privilege_boundary(
        fetch_access=fetch,
        principals={"admin": True, "member": False, "guest": False},
        resource="/api/profile/123",
    )
    assert result["policy_mismatches"] == 0
    assert result["outcome"] == "no_policy_mismatch_observed"


@pytest.mark.asyncio
async def test_privilege_boundary_flags_unexpected_access():
    async def fetch(identity, resource):
        return {"authorized": True, "status": 200}

    result = await compare_privilege_boundary(
        fetch_access=fetch,
        principals={"owner": True, "other": False},
        resource="/api/private/1",
    )
    assert result["policy_mismatches"] == 1
