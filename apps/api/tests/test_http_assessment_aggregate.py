from zyron_api.scans.http_assessment import assessment_issues

def test_aggregate_issue_list_is_sorted_and_unique():
    issues = assessment_issues({"server": "product", "cache-control": "public"}, "http", 200)
    assert issues == sorted(set(issues))
    assert "server" in issues
