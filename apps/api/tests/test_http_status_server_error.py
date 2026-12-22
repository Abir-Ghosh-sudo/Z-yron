from zyron_api.scans.http_assessment import status_issues

def test_server_error_status_is_observational():
    assert status_issues(503) == ["http-server-error"]
