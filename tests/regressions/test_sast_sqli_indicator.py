# Regression test added in PR #11.
from zyron_api.security_testing.models import SourceFile
from zyron_api.security_testing.sast import analyze_source_files


def test_sql_interpolation_is_reported_as_potential() -> None:
    findings = analyze_source_files([
        SourceFile(
            path="queries.py",
            content='cursor.execute(f"SELECT * FROM users WHERE id={user_id}")',
        )
    ])

    assert any(item.rule_id == "ZY-SQL-001" for item in findings)
