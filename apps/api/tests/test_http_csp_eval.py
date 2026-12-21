from zyron_api.scans.http_assessment import csp_issues

def test_unsafe_eval_is_reported_as_exact_source_token():
    assert "csp-unsafe-eval" in csp_issues({"content-security-policy": "default-src 'self'; script-src 'unsafe-eval'"})

def test_unsafe_eval_substring_is_not_reported():
    assert "csp-unsafe-eval" not in csp_issues({"content-security-policy": "default-src 'self'; script-src 'unsafe-eval-ish'"})
