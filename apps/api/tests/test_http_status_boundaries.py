from zyron_api.scans.http_assessment import status_issues

def test_status_code_100_is_valid():
    assert status_issues(100) == []

def test_status_code_599_is_server_error():
    assert status_issues(599) == ["http-server-error"]

def test_status_code_600_is_invalid():
    assert status_issues(600) == ["http-invalid-status"]
