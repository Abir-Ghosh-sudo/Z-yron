from zyron_api.scans.http_assessment import cookie_issues, parse_header_lines

def test_multiple_cookies_are_assessed_independently():
    headers = parse_header_lines(["Set-Cookie: a=x; Secure; HttpOnly; SameSite=Lax", "Set-Cookie: b=y; Secure"])
    issues = cookie_issues(headers)
    assert "cookie-missing-httponly" in issues
    assert "cookie-missing-samesite" in issues
