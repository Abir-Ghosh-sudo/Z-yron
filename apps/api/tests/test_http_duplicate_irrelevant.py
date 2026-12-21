from zyron_api.scans.http_assessment import duplicate_security_headers

def test_duplicate_non_security_header_is_not_reported():
    assert duplicate_security_headers(["X-Trace: a", "x-trace: b"]) == []
