# Regression test added in PR #19.
from zyron_api.security_testing.models import SourceFile
from zyron_api.security_testing.sast import analyze_source_files


def test_shell_true_subprocess_is_reported() -> None:
    findings = analyze_source_files([
        SourceFile(
            path="commands.py",
            content="subprocess.run(command, shell=True)",
        )
    ])

    assert any(item.rule_id == "ZY-CMD-001" for item in findings)
