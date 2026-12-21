from zyron_api.scans.http_assessment import cache_issues

def test_public_cache_with_set_cookie_is_flagged():
    assert cache_issues({"cache-control": "max-age=60, public", "set-cookie": "sid=x"}) == ["personalized-response-publicly-cacheable"]
