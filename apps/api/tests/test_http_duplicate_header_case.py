from zyron_api.scans.http_assessment import duplicate_security_headers

def test_duplicate_security_header_names_are_case_insensitive():
    assert duplicate_security_headers(["X-Frame-Options: DENY", "x-frame-options: SAMEORIGIN"]) == ["x-frame-options"]
