from zyron_api.scans.http_assessment import cors_issues

def test_single_explicit_origin_is_not_multiple_origins():
    assert cors_issues({"access-control-allow-origin": "https://app.example"}) == []
