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

