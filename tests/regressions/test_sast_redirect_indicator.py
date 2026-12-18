# Regression test added in PR #24.
from zyron_api.security_testing.models import SourceFile
from zyron_api.security_testing.sast import analyze_source_files


def test_request_controlled_redirect_is_reported() -> None:
    findings = analyze_source_files([
        SourceFile(
            path="redirects.py",
            content="redirect(request.args['next'])",
        )
    ])

    assert any(item.rule_id == "ZY-REDIRECT-001" for item in findings)
