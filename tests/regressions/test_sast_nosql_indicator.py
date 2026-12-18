# Regression test added in PR #18.
from zyron_api.security_testing.models import SourceFile
from zyron_api.security_testing.sast import analyze_source_files


def test_nosql_operator_marker_is_reported() -> None:
    findings = analyze_source_files([
        SourceFile(path="query.py", content='query = {"$where": user_expression}')
    ])

    assert any(item.rule_id == "ZY-NOSQL-001" for item in findings)
