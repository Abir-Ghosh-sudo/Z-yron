from zyron_api.scans.http_assessment import missing_security_headers

def test_http_baseline_does_not_require_hsts():
    missing = missing_security_headers({}, "http")
    assert "strict-transport-security" not in missing
    assert "content-security-policy" in missing
