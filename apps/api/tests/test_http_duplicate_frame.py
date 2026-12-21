from zyron_api.scans.http_assessment import duplicate_security_headers

def test_repeated_frame_options_is_reported():
    assert duplicate_security_headers(["X-Frame-Options: DENY", "x-frame-options: SAMEORIGIN"]) == ["x-frame-options"]
