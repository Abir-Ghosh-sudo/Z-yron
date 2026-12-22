from zyron_api.scans.http_assessment import safe_evidence_headers

def test_cookie_and_server_fields_are_excluded_from_safe_header_evidence():
    assert safe_evidence_headers({"set-cookie": "sid=secret", "server": "internal"}) == []
