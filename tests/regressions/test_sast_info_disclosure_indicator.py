# Regression test added in PR #26.
from zyron_api.security_testing.models import SourceFile
from zyron_api.security_testing.sast import analyze_source_files


def test_debug_mode_is_reported_as_potential_disclosure() -> None:
    findings = analyze_source_files([
        SourceFile(path="settings.py", content="DEBUG = True")
    ])

    assert any(item.rule_id == "ZY-INFO-001" for item in findings)
