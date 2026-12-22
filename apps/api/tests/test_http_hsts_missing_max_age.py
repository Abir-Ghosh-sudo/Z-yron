from zyron_api.scans.http_assessment import hsts_issues

def test_hsts_without_max_age_is_reported():
    assert hsts_issues({"strict-transport-security": "includeSubDomains"}, "https") == ["hsts-max-age-absent"]
