# Regression test added in PR #23.
from zyron_api.security_testing.models import SourceFile
from zyron_api.security_testing.sast import analyze_source_files


def test_wildcard_cors_origin_is_reported() -> None:
    findings = analyze_source_files([
        SourceFile(path="cors.py", content='allow_origins = ["*"]')
    ])

    assert any(item.rule_id == "ZY-CORS-001" for item in findings)
