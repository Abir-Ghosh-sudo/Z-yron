from zyron_api.scans.http_assessment import cookie_issues

def test_absent_cookie_header_has_no_cookie_findings():
    assert cookie_issues({}) == []
