from zyron_api.scans.http_assessment import referrer_policy_issues

def test_unsafe_url_policy_is_weak():
    assert referrer_policy_issues({"referrer-policy": "unsafe-url"}) == ["referrer-policy-weak"]

def test_strict_origin_policy_is_accepted():
    assert referrer_policy_issues({"referrer-policy": "strict-origin"}) == []
