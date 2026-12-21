from zyron_api.scans.http_assessment import cache_issues

def test_public_cache_with_authorization_context_is_flagged():
    assert cache_issues({"cache-control": "public", "authorization": "present"}) == ["personalized-response-publicly-cacheable"]

def test_private_cache_is_not_flagged():
    assert cache_issues({"cache-control": "private, max-age=30"}) == []
