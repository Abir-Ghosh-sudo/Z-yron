from zyron_api.scans.http_assessment import server_disclosure

def test_only_disclosure_header_names_are_returned():
    assert server_disclosure({"server": "nginx/1.2", "x-powered-by": "framework"}) == ["server", "x-powered-by"]

def test_disclosure_values_are_never_returned():
    assert "nginx/1.2" not in server_disclosure({"server": "nginx/1.2"})
