from zyron_api.scans.http_assessment import duplicate_security_headers

def test_repeated_unwatched_header_is_ignored():
    assert duplicate_security_headers(["X-Request-ID: a", "X-Request-ID: b"]) == []
