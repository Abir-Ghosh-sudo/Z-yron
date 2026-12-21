from zyron_api.scans.http_assessment import missing_security_headers

def test_https_baseline_requires_hsts():
    assert "strict-transport-security" in missing_security_headers({}, "https")

def test_present_baseline_headers_are_excluded():
    assert missing_security_headers({"content-security-policy": "default-src 'self'"}, "https").count("content-security-policy") == 0
