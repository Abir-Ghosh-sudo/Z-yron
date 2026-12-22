from zyron_api.scans.http_assessment import missing_security_headers

def test_partial_http_baseline_returns_only_absent_names():
    assert missing_security_headers({"x-frame-options": "DENY"}, "http") == ["content-security-policy", "x-content-type-options", "referrer-policy", "permissions-policy"]
