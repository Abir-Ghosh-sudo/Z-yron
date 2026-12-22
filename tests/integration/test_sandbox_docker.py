"""Opt-in integration tests against a real, local Docker daemon.

Set ZYRON_RUN_DOCKER_INTEGRATION=1 and ZYRON_SANDBOX_TEST_IMAGE to a
preloaded immutable image digest to run these tests. CI unit jobs skip them.
"""
from __future__ import annotations

import os
import re
import uuid
from pathlib import Path

import pytest

from zyron_api.sandbox.runtime import run_sandbox

pytestmark = pytest.mark.skipif(
    os.getenv("ZYRON_RUN_DOCKER_INTEGRATION") != "1"
    or not os.getenv("ZYRON_SANDBOX_TEST_IMAGE"),
    reason="requires an explicitly enabled Docker daemon and preloaded digest-pinned image",
)


@pytest.mark.asyncio
async def test_real_docker_workspace_is_read_only_and_artifacts_return(tmp_path: Path):
    image = os.environ["ZYRON_SANDBOX_TEST_IMAGE"]
    assert re.fullmatch(r"[a-z0-9][a-z0-9._/-]*@sha256:[a-f0-9]{64}", image)
    workspace = tmp_path / "workspace"
    output = tmp_path / "output"
    workspace.mkdir()
    output.mkdir(mode=0o777)
    output.chmod(0o777)
    source = workspace / "input.txt"
    source.write_text("sandbox-integration", encoding="utf-8")
    source.chmod(0o444)

    result = await run_sandbox(
        image=image,
        command=(
            "sh", "-c",
            "cat /workspace/input.txt > /output/result.txt && "
            "if touch /workspace/should-fail 2>/dev/null; then exit 9; fi",
        ),
        container_name="zyron-" + uuid.uuid4().hex,
        workspace_path=workspace,
        output_path=output,
    )

    assert result.exit_code == 0, result.stderr.decode("utf-8", errors="replace")
    assert (output / "result.txt").read_text(encoding="utf-8") == "sandbox-integration"
    assert not (workspace / "should-fail").exists()
