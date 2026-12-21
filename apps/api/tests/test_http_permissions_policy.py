from zyron_api.scans.http_assessment import permissions_policy_issues

def test_wildcard_permissions_policy_is_reported():
    assert permissions_policy_issues({"permissions-policy": "camera=(*), microphone=()"}) == ["permissions-policy-wildcard"]

def test_explicit_empty_allowlist_is_not_wildcard():
    assert permissions_policy_issues({"permissions-policy": "camera=(), microphone=()"}) == []
