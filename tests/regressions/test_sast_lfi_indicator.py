# Regression test added in PR #15.
from zyron_api.security_testing.models import SourceFile
from zyron_api.security_testing.sast import analyze_source_files


def test_request_controlled_send_file_path_is_reported() -> None:
    findings = analyze_source_files([
        SourceFile(path="files.py", content="send_file(request.args['path'])")
    ])

    assert any(item.rule_id == "ZY-LFI-001" for item in findings)
