# Regression test added in PR #16.
from zyron_api.security_testing.models import SourceFile
from zyron_api.security_testing.sast import analyze_source_files


def test_request_controlled_open_path_is_reported() -> None:
    findings = analyze_source_files([
        SourceFile(path="storage.py", content="open(request.path)")
    ])

    assert any(item.rule_id == "ZY-PATH-001" for item in findings)
