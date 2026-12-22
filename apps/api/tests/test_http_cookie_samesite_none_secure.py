from zyron_api.scans.http_assessment import cookie_issues

def test_samesite_none_with_secure_is_not_flagged():
    issues = cookie_issues({"set-cookie": "sid=x; Secure; HttpOnly; SameSite=None"})
    assert "cookie-samesite-none-without-secure" not in issues
