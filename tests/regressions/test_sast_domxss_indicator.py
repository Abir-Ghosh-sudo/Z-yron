# Regression test added in PR #25.
from zyron_api.security_testing.models import SourceFile
from zyron_api.security_testing.sast import analyze_source_files


def test_document_write_sink_is_reported() -> None:
    findings = analyze_source_files([
        SourceFile(path="browser.js", content="document.write(location.hash)")
    ])

    assert any(item.rule_id == "ZY-DOMXSS-001" for item in findings)
