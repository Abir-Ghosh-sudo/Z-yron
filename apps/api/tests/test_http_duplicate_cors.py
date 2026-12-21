from zyron_api.scans.http_assessment import duplicate_security_headers

def test_repeated_allow_origin_is_reported():
    assert duplicate_security_headers(["Access-Control-Allow-Origin: a", "access-control-allow-origin: b"]) == ["access-control-allow-origin"]
