from zyron_api.scans.http_assessment import cookie_issues

def test_cookie_without_name_value_pair_is_malformed():
    assert cookie_issues({"set-cookie": "malformed-cookie"}) == ["cookie-malformed"]
