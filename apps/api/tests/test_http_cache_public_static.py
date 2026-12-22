from zyron_api.scans.http_assessment import cache_issues

def test_public_cache_without_personalization_context_is_not_flagged():
    assert cache_issues({"cache-control": "public, max-age=3600"}) == []
