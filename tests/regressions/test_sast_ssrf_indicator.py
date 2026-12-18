# Regression test added in PR #13.
from zyron_api.security_testing.models import SourceFile
from zyron_api.security_testing.sast import analyze_source_files


def test_request_controlled_http_url_is_reported_as_potential() -> None:
    findings = analyze_source_files([
        SourceFile(path="client.py", content="requests.get(request.url)")
    ])

    assert any(item.rule_id == "ZY-SSRF-001" for item in findings)
