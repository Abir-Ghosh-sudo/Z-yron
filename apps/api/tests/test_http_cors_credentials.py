from zyron_api.scans.http_assessment import cors_issues

def test_invalid_credentials_boolean_is_reported():
    assert cors_issues({"access-control-allow-credentials": "yes"}) == ["cors-invalid-credentials-value"]

def test_false_credentials_value_is_valid():
    assert cors_issues({"access-control-allow-credentials": "false"}) == []
