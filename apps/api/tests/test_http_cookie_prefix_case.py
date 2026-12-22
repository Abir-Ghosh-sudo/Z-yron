from zyron_api.scans.http_assessment import cookie_issues

def test_cookie_prefix_names_are_case_sensitive():
    issues = cookie_issues({"set-cookie": "__host-id=x; Secure; Path=/; HttpOnly; SameSite=Lax"})
    assert "cookie-host-prefix-invalid" not in issues
