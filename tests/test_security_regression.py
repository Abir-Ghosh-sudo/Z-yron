"""Cross-component security regression tests for the Z-yron backend."""

from __future__ import annotations

import pytest

from zyron_api.sandbox.policy import SandboxPolicyError, build_docker_argv
from zyron_api.security_testing.models import SourceAnalysisRequest
from zyron_api.security_testing.sast import analyze_source_files
from zyron_api.scans import executor

IMAGE = "registry.example/scanner@sha256:" + "a" * 64


def test_sandbox_policy_never_mounts_host_or_enables_network():
    argv = build_docker_argv(image=IMAGE, command=("scanner", "--check"))
    joined = " ".join(argv)
    assert "--network=none" in joined
    assert "--read-only" in joined
    assert "/var/run/docker.sock" not in joined


def test_sandbox_policy_rejects_invalid_container_identity():
    with pytest.raises(SandboxPolicyError):
        build_docker_argv(image=IMAGE, command=("scanner",), container_name="../escape")



def test_sast_analysis_does_not_execute_source_payload(tmp_path):
    marker = tmp_path / "executed"
    source = f"open({str(marker)!r}, 'w').write('bad')"
    request = SourceAnalysisRequest(files=[{"path": "payload.py", "content": source}])
    analyze_source_files(request.files)
    assert not marker.exists()



def test_sast_findings_keep_potential_status():
    request = SourceAnalysisRequest(files=[{
        "path": "sample.py", "content": "value = eval(user_input)\\n"
    }])
    findings = analyze_source_files(request.files)
    assert findings
    assert {finding.status for finding in findings} == {"potential"}



def test_passive_assessment_does_not_retain_cookie_values():
    headers = {"set-cookie": "session=secret; Path=/"}
    issues = executor._cookie_issues(headers)
    assert "secret" not in " ".join(issues)
    assert set(issues) == {
        "cookie-missing-secure", "cookie-missing-httponly", "cookie-missing-samesite"
    }

