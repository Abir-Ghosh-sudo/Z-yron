from zyron_api.scans.http_assessment import csp_issues

def test_missing_default_src_is_reported():
    assert csp_issues({"content-security-policy": "script-src 'self'"}) == ["csp-default-src-absent"]

def test_default_src_directive_is_case_insensitive():
    assert "csp-default-src-absent" not in csp_issues({"content-security-policy": "DEFAULT-SRC 'self'"})
