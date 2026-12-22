from zyron_api.scans.http_assessment import csp_issues

def test_absent_csp_is_reported():
    assert csp_issues({}) == ["csp-absent"]
