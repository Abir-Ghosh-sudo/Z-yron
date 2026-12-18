# Regression test added in PR #14.
from zyron_api.security_testing.models import SourceFile
from zyron_api.security_testing.sast import analyze_source_files


def test_dynamic_eval_is_reported_as_potential() -> None:
    findings = analyze_source_files([
        SourceFile(path="runtime.py", content="result = eval(user_input)")
    ])

    assert any(item.rule_id == "ZY-RCE-001" for item in findings)
