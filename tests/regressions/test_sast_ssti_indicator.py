# Regression test added in PR #20.
from zyron_api.security_testing.models import SourceFile
from zyron_api.security_testing.sast import analyze_source_files


def test_request_controlled_template_is_reported() -> None:
    findings = analyze_source_files([
        SourceFile(
            path="templates.py",
            content="render_template_string(request.args['template'])",
        )
    ])

    assert any(item.rule_id == "ZY-SSTI-001" for item in findings)
