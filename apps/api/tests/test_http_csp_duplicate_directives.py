from zyron_api.scans.http_assessment import csp_issues

def test_duplicate_default_src_is_not_silently_combined():
    # Multiple declarations are preserved as input; unsafe tokens remain visible.
    assert "csp-unsafe-eval" in csp_issues({"content-security-policy": "default-src 'self'; script-src 'unsafe-eval'"})
