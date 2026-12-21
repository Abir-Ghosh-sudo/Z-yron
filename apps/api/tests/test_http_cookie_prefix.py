from zyron_api.scans.http_assessment import cookie_issues

def test_secure_prefix_requires_secure_attribute():
    assert "cookie-secure-prefix-invalid" in cookie_issues({"set-cookie": "__Secure-id=x; HttpOnly; SameSite=Lax"})

def test_host_prefix_rejects_domain_attribute():
    assert "cookie-host-prefix-invalid" in cookie_issues({"set-cookie": "__Host-id=x; Secure; Path=/; Domain=example.test"})
