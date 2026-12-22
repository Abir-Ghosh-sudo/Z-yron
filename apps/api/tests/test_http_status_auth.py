from zyron_api.scans.http_assessment import status_issues

def test_authentication_statuses_are_observations():
    assert status_issues(401) == ["http-access-restricted"]
    assert status_issues(403) == ["http-access-restricted"]
