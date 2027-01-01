"""Fail-closed Docker invocation policy for untrusted scanner workers."""
from __future__ import annotations

from dataclasses import dataclass
import os
import math
import re
from collections.abc import Sequence
from pathlib import Path

_IMAGE_DIGEST = re.compile(r"^[a-z0-9][a-z0-9._/-]*@sha256:[a-f0-9]{64}$")
_CONTAINER_NAME = re.compile(r"^zyron-[a-zA-Z0-9][a-zA-Z0-9_.-]{0,54}$")


class SandboxPolicyError(ValueError):
    """Raised when a sandbox request would weaken the isolation boundary."""


@dataclass(frozen=True, slots=True)
class SandboxLimits:
    memory_bytes: int = 512 * 1024 * 1024
    cpu_count: float = 1.0
    pids: int = 128
    wall_timeout_seconds: int = 60
    tmpfs_bytes: int = 64 * 1024 * 1024

    def validate(self) -> None:
        integer_limits = (
            ("memory_bytes", self.memory_bytes, 16 * 1024 * 1024, 4 * 1024**3),
            ("pids", self.pids, 1, 512),
            ("wall_timeout_seconds", self.wall_timeout_seconds, 1, 900),
            ("tmpfs_bytes", self.tmpfs_bytes, 1024 * 1024, 256 * 1024 * 1024),
        )
        for name, value, minimum, maximum in integer_limits:
            if type(value) is not int or not minimum <= value <= maximum:
                raise SandboxPolicyError(f"{name} must be an integer between {minimum} and {maximum}")
        if isinstance(self.cpu_count, bool) or not isinstance(self.cpu_count, (int, float)):
            raise SandboxPolicyError("cpu_count must be numeric")
        if not math.isfinite(self.cpu_count) or not 0.1 <= self.cpu_count <= 4:
            raise SandboxPolicyError("cpu_count must be between 0.1 and 4")


def validate_container_name(name: str) -> str:
    """Only permit names in the runtime-owned namespace before issuing docker kill."""
    if not isinstance(name, str) or not _CONTAINER_NAME.fullmatch(name):
        raise SandboxPolicyError("container name must use the zyron- namespace")
    return name


def build_docker_argv(
    *,
    image: str,
    command: Sequence[str],
    limits: SandboxLimits = SandboxLimits(),
    container_name: str | None = None,
    workspace_path: Path | None = None,
    output_path: Path | None = None,
) -> tuple[str, ...]:
    """Build a hardened Docker argv with only explicit, constrained workspace mounts."""
    limits.validate()
    if not isinstance(image, str) or not _IMAGE_DIGEST.fullmatch(image):
        raise SandboxPolicyError("image must be an immutable sha256 digest reference")
    if not isinstance(command, (tuple, list)) or not 1 <= len(command) <= 128:
        raise SandboxPolicyError("command must contain 1 to 128 arguments")
    for part in command:
        if not isinstance(part, str) or not part or "\x00" in part or len(part) > 4096:
            raise SandboxPolicyError("command arguments must be bounded non-empty strings")
    if container_name is not None:
        validate_container_name(container_name)

    worker_id = os.getenv("ZYRON_SANDBOX_WORKER_ID", "default")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", worker_id):
        raise SandboxPolicyError("worker identity label is invalid")
    args = [
        "docker", "run", "--rm", "--pull=never",
        "--label", "com.zyron.worker-id=" + worker_id,
        "--label", "com.zyron.managed=true",
        "--label", "com.zyron.job-id=" + (container_name or "unassigned"),
        "--network=none",
        "--ipc=private",
        "--cgroupns=private",
        "--uts=private",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--security-opt=apparmor=docker-default",
        "--pids-limit", str(limits.pids),
        "--memory", str(limits.memory_bytes),
        "--memory-swap", str(limits.memory_bytes),
        "--cpus", str(limits.cpu_count),
        "--oom-kill-disable=false",
        "--restart=no",
        "--user", "65532:65532",
        "--tmpfs", f"/tmp:rw,noexec,nosuid,nodev,size={limits.tmpfs_bytes}",
        "--log-driver=none",
        "--init",
        "--shm-size=16m",
        "--ulimit", "nofile=1024:1024",
        "--ulimit", "core=0:0",
    ]
    if (workspace_path is None) != (output_path is None):
        raise SandboxPolicyError("workspace and output mounts must be provided together")
    if workspace_path is not None and output_path is not None:
        for path, label in ((workspace_path, "workspace"), (output_path, "output")):
            if path.is_symlink() or not path.is_absolute() or not path.is_dir():
                raise SandboxPolicyError(f"{label} mount must be an existing absolute directory")
            if path.resolve() != path:
                raise SandboxPolicyError(f"{label} mount path must not contain symlinks")
        args.extend([
            "--mount", f"type=bind,src={workspace_path},dst=/workspace,readonly,bind-propagation=rprivate",
            "--mount", f"type=bind,src={output_path},dst=/output,bind-propagation=rprivate",
            "--workdir", "/workspace",
        ])
    if container_name is not None:
        args.extend(["--name", container_name])
    args.extend([image, *command])
    return tuple(args)
