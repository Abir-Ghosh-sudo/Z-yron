from zyron_api.scans.http_assessment import cors_issues

def test_wildcard_origin_without_credentials_is_reported():
    assert cors_issues({"access-control-allow-origin": "*"}) == ["cors-wildcard-origin"]

def test_wildcard_origin_with_credentials_has_specific_issue():
    assert cors_issues({"access-control-allow-origin": "*", "access-control-allow-credentials": "true"}) == ["cors-wildcard-with-credentials"]
