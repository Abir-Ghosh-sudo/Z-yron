from zyron_api.scans.http_assessment import cookie_issues

def test_host_cookie_requires_root_path():
    issues = cookie_issues({"set-cookie": "__Host-id=x; Secure; Path=/app"})
    assert "cookie-host-prefix-invalid" in issues
