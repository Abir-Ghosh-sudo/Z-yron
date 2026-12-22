from zyron_api.scans.http_assessment import cache_issues

def test_public_substring_in_extension_directive_is_not_public_directive():
    assert cache_issues({"cache-control": "x-public=maybe"}) == []
