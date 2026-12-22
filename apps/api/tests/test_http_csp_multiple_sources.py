from zyron_api.scans.http_assessment import csp_issues

def test_unsafe_inline_in_objective_directive_is_detected():
    assert "csp-unsafe-inline" in csp_issues({"content-security-policy": "default-src 'self'; style-src 'unsafe-inline'"})
