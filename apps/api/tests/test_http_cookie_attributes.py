from zyron_api.scans.http_assessment import cookie_issues

def test_cookie_attributes_are_case_insensitive():
    assert cookie_issues({"set-cookie": "sid=x; sEcUrE; hTtPoNlY; sAmEsItE=Lax"}) == []

def test_cookie_missing_flags_do_not_expose_cookie_name_or_value():
    issues = cookie_issues({"set-cookie": "private-session=very-secret"})
    assert "very-secret" not in " ".join(issues)
    assert "private-session" not in " ".join(issues)
