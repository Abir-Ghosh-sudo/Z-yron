from zyron_api.scans.http_assessment import status_issues

def test_success_status_is_not_flagged():
    assert status_issues(200) == []
