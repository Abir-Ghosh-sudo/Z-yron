from zyron_api.scans.http_assessment import referrer_policy_issues

def test_unknown_referrer_policy_is_invalid():
    assert referrer_policy_issues({"referrer-policy": "send-everything"}) == ["referrer-policy-invalid"]

def test_empty_referrer_policy_is_absent():
    assert referrer_policy_issues({}) == ["referrer-policy-absent"]
