from zyron_api.scans.http_assessment import hsts_issues

def test_long_hsts_max_age_is_accepted():
    assert hsts_issues({"strict-transport-security": "max-age=31536000; includeSubDomains"}, "https") == []
