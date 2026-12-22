from zyron_api.scans.http_assessment import hsts_issues

def test_hsts_absence_on_http_is_not_reported():
    assert hsts_issues({}, "http") == []
