from zyron_api.scans.http_assessment import cookie_issues

def test_host_cookie_rejects_domain_attribute_case_insensitively():
    issues = cookie_issues({"set-cookie": "__Host-id=x; Secure; Path=/; dOmAiN=example.test"})
    assert "cookie-host-prefix-invalid" in issues
