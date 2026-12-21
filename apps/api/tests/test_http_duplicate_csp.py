from zyron_api.scans.http_assessment import duplicate_security_headers

def test_repeated_csp_is_reported_once():
    assert duplicate_security_headers(["Content-Security-Policy: a", "content-security-policy: b"]) == ["content-security-policy"]
