from zyron_api.scans.http_assessment import missing_security_headers

def test_complete_https_header_baseline_has_no_missing_entries():
    headers = {name: "present" for name in ["strict-transport-security", "content-security-policy", "x-content-type-options", "x-frame-options", "referrer-policy", "permissions-policy"]}
    assert missing_security_headers(headers, "https") == []
