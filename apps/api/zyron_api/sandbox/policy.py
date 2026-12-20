"""Fail-closed Docker invocation policy for untrusted scanner workers.

This module builds an argument vector only; it never starts Docker itself. The
runtime supervisor must enforce the wall-clock timeout and kill the whole
container process group on cancellation.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from collections.abc import Sequence


_IMAGE_DIGEST = re.compile(r"^[a-z0-9][a-z0-9._/-]*@sha256:[a-f0-9]{64}$")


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
        if not 16 * 1024 * 1024 <= self.memory_bytes <= 4 * 1024**3:
            raise SandboxPolicyError("memory_bytes must be between 16 MiB and 4 GiB")
        if not 0.1 <= self.cpu_count <= 4:
            raise SandboxPolicyError("cpu_count must be between 0.1 and 4")
        if not 1 <= self.pids <= 512:
            raise SandboxPolicyError("pids must be between 1 and 512")
        if not 1 <= self.wall_timeout_seconds <= 900:
            raise SandboxPolicyError("wall timeout must be between 1 and 900 seconds")
        if not 1024 * 1024 <= self.tmpfs_bytes <= 256 * 1024 * 1024:
            raise SandboxPolicyError("tmpfs_bytes must be between 1 MiB and 256 MiB")


def build_docker_argv(
    *,
    image: str,
    command: Sequence[str],
    limits: SandboxLimits = SandboxLimits(),
    container_name: str | None = None,
) -> tuple[str, ...]:
    """Build a hardened, network-isolated docker run argv without shell parsing.

    Images must be immutable digest references. No host mounts, Docker socket,
    privileged mode, added capabilities, or network access are ever permitted.
    """
    limits.validate()
    if not _IMAGE_DIGEST.fullmatch(image):
        raise SandboxPolicyError("image must be an immutable sha256 digest reference")
    if not command or any(not isinstance(part, str) or not part or "\x00" in part for part in command):
        raise SandboxPolicyError("command must contain non-empty NUL-free arguments")
    if container_name is not None and not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}", container_name):
        raise SandboxPolicyError("invalid container name")

    args = [
        "docker", "run", "--rm",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--pids-limit", str(limits.pids),
        "--memory", str(limits.memory_bytes),
        "--memory-swap", str(limits.memory_bytes),
        "--cpus", str(limits.cpu_count),
        "--user", "65532:65532",
        "--tmpfs", f"/tmp:rw,noexec,nosuid,nodev,size={limits.tmpfs_bytes}",
        "--log-driver=none",
        "--init",
        "--shm-size=16m",
        "--ulimit", "nofile=1024:1024",
        "--ulimit", "core=0:0",
    ]
    if container_name is not None:
        args.extend(["--name", container_name])
    args.extend([image, *command])
    return tuple(args)
