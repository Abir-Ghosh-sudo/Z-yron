from zyron_api.scans.http_assessment import cors_issues

def test_absent_cors_headers_are_not_flagged():
    assert cors_issues({}) == []
