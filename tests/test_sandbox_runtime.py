import asyncio

import pytest

from zyron_api.sandbox.runtime import (
    SandboxExecutionTimeout,
    SandboxResult,
    run_sandbox,
)
from zyron_api.sandbox.policy import SandboxLimits

IMAGE = "registry.example/scanner@sha256:" + "a" * 64


class FakeReader:
    def __init__(self, data: bytes):
        self.data = data

    async def read(self, size: int) -> bytes:
        chunk, self.data = self.data[:size], self.data[size:]
        return chunk


class FakeProcess:
    def __init__(self, returncode=0, stdout=b"ok", stderr=b""):
        self.returncode = returncode
        self.stdout = FakeReader(stdout)
        self.stderr = FakeReader(stderr)
        self.killed = False

    async def wait(self):
        return self.returncode

    def kill(self):
        self.killed = True
        self.returncode = -9


@pytest.mark.asyncio
async def test_runtime_uses_exec_argv_and_bounds_output(monkeypatch):
    captured = {}
    process = FakeProcess(stdout=b"0123456789")

    async def fake_exec(*argv, **kwargs):
        captured["argv"] = argv
        return process

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    result = await run_sandbox(
        image=IMAGE, command=("scanner", "--safe"), container_name="zyron-test",
        output_limit_bytes=5,
    )
    assert captured["argv"][0:2] == ("docker", "run")
    assert "; touch /tmp/x" not in captured["argv"]
    assert result == SandboxResult(0, b"01234", b"", True, False)


@pytest.mark.asyncio
async def test_runtime_rejects_unbounded_output_configuration():
    with pytest.raises(ValueError):
        await run_sandbox(
            image=IMAGE, command=("scanner",), container_name="zyron-test",
            output_limit_bytes=0,
        )


@pytest.mark.asyncio
async def test_runtime_kills_cli_when_wall_timeout_expires(monkeypatch):
    process = FakeProcess(returncode=None)
    killed = []

    async def fake_exec(*argv, **kwargs):
        if argv[:2] == ("docker", "kill"):
            killed.append(argv)
            return FakeProcess()
        return process

    async def never_wait():
        while not process.killed:
            await asyncio.sleep(0.001)
        return process.returncode

    process.wait = never_wait
    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    with pytest.raises(SandboxExecutionTimeout):
        await run_sandbox(
            image=IMAGE, command=("scanner",), container_name="zyron-timeout",
            limits=SandboxLimits(wall_timeout_seconds=1),
        )
    assert killed and process.killed


@pytest.mark.asyncio
async def test_runtime_rejects_container_names_outside_its_namespace(monkeypatch):
    called = False

    async def fake_exec(*argv, **kwargs):
        nonlocal called
        called = True
        return FakeProcess()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    with pytest.raises(ValueError):
        await run_sandbox(
            image=IMAGE, command=("scanner",), container_name="unrelated-container"
        )
    assert called is False


@pytest.mark.asyncio
async def test_runtime_rejects_boolean_output_limit():
    with pytest.raises(ValueError):
        await run_sandbox(
            image=IMAGE, command=("scanner",), container_name="zyron-test",
            output_limit_bytes=True,
        )
