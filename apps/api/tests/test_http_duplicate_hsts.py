from zyron_api.scans.http_assessment import duplicate_security_headers

def test_repeated_hsts_is_reported():
    assert duplicate_security_headers(["Strict-Transport-Security: max-age=1", "strict-transport-security: max-age=2"]) == ["strict-transport-security"]
