"""Async Docker sandbox supervisor with bounded output and fail-closed cleanup."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from pathlib import Path

from zyron_api.sandbox.policy import (
    SandboxLimits,
    build_docker_argv,
    validate_container_name,
)


@dataclass(frozen=True, slots=True)
class SandboxResult:
    exit_code: int
    stdout: bytes
    stderr: bytes
    stdout_truncated: bool
    stderr_truncated: bool


class SandboxExecutionError(RuntimeError):
    """Raised when the sandbox cannot be started or supervised safely."""


class SandboxExecutionTimeout(SandboxExecutionError):
    """Raised after the container is force-stopped at its wall-clock limit."""


async def _read_bounded(reader: asyncio.StreamReader, limit: int) -> tuple[bytes, bool]:
    chunks: list[bytes] = []
    size = 0
    truncated = False
    while chunk := await reader.read(16_384):
        remaining = limit - size
        if remaining > 0:
            kept = chunk[:remaining]
            chunks.append(kept)
            size += len(kept)
        if len(chunk) > max(remaining, 0):
            truncated = True
    return b"".join(chunks), truncated


async def _stop_container(name: str) -> None:
    """Kill only a runtime-owned container and bound the cleanup subprocess."""
    process: asyncio.subprocess.Process | None = None
    try:
        process = await asyncio.create_subprocess_exec(
            "docker", "kill", "--signal=KILL", name,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        await asyncio.wait_for(process.wait(), timeout=5)
    except (OSError, TimeoutError):
        if process is not None and process.returncode is None:
            process.kill()
            try:
                await asyncio.wait_for(process.wait(), timeout=1)
            except TimeoutError:
                pass


async def _terminate_cli(process: asyncio.subprocess.Process) -> None:
    if process.returncode is None:
        process.kill()
    try:
        await asyncio.wait_for(process.wait(), timeout=5)
    except TimeoutError as exc:
        raise SandboxExecutionError("Docker CLI did not terminate after kill") from exc


async def run_sandbox(
    *,
    image: str,
    command: tuple[str, ...],
    container_name: str,
    limits: SandboxLimits = SandboxLimits(),
    output_limit_bytes: int = 1_048_576,
    workspace_path: Path | None = None,
    output_path: Path | None = None,
) -> SandboxResult:
    """Run one isolated container; never invoke a shell or inherit host mounts."""
    validate_container_name(container_name)
    if type(output_limit_bytes) is not int or not 1 <= output_limit_bytes <= 16 * 1024 * 1024:
        raise ValueError("output_limit_bytes must be an integer between 1 byte and 16 MiB")
    argv = build_docker_argv(
        image=image, command=command, limits=limits, container_name=container_name,
        workspace_path=workspace_path, output_path=output_path,
    )
    try:
        process = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except OSError as exc:
        raise SandboxExecutionError("Unable to start the Docker CLI") from exc

    assert process.stdout is not None and process.stderr is not None
    stdout_task = asyncio.create_task(_read_bounded(process.stdout, output_limit_bytes))
    stderr_task = asyncio.create_task(_read_bounded(process.stderr, output_limit_bytes))
    try:
        await asyncio.wait_for(process.wait(), timeout=limits.wall_timeout_seconds)
        stdout, stderr = await asyncio.gather(stdout_task, stderr_task)
    except TimeoutError as exc:
        await _stop_container(container_name)
        await _terminate_cli(process)
        await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)
        raise SandboxExecutionTimeout("Sandbox exceeded its wall-clock limit") from exc
    except asyncio.CancelledError:
        await _stop_container(container_name)
        await _terminate_cli(process)
        for task in (stdout_task, stderr_task):
            if not task.done():
                task.cancel()
        await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)
        raise
    except Exception:
        await _stop_container(container_name)
        await _terminate_cli(process)
        for task in (stdout_task, stderr_task):
            if not task.done():
                task.cancel()
        await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)
        raise

    if process.returncode is None:
        raise SandboxExecutionError("Docker CLI exited without a return code")
    return SandboxResult(
        exit_code=process.returncode,
        stdout=stdout[0],
        stderr=stderr[0],
        stdout_truncated=stdout[1],
        stderr_truncated=stderr[1],
    )
