from zyron_api.scans.http_assessment import safe_evidence_headers

def test_only_allowlisted_header_names_are_returned():
    assert safe_evidence_headers({"content-security-policy": "x", "set-cookie": "secret=x", "server": "hidden"}) == ["content-security-policy"]
