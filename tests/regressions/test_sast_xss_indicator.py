# Regression test added in PR #12.
from zyron_api.security_testing.models import SourceFile
from zyron_api.security_testing.sast import analyze_source_files


def test_inner_html_assignment_is_reported_as_potential() -> None:
    findings = analyze_source_files([
        SourceFile(path="view.ts", content="element.innerHTML = userValue")
    ])

    assert any(item.rule_id == "ZY-XSS-001" for item in findings)
