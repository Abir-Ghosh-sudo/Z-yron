from zyron_api.scans.http_assessment import hsts_issues

def test_hsts_requires_numeric_max_age():
    assert hsts_issues({"strict-transport-security": "max-age=abc"}, "https") == ["hsts-invalid-max-age"]

def test_hsts_is_not_assessed_on_plain_http():
    assert hsts_issues({}, "http") == []
