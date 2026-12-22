from zyron_api.scans.http_assessment import cache_issues

def test_missing_cache_control_is_reported():
    assert cache_issues({}) == ["cache-control-absent"]
