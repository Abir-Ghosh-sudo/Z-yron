"""Fail-closed sandbox policy contracts, independent of the Docker daemon."""
from __future__ import annotations
from dataclasses import dataclass
from pathlib import PurePosixPath
import re
from collections.abc import Mapping, Sequence
from zyron_api.sandbox.policy import SandboxPolicyError, SandboxLimits
_NAME=re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$")
_ENV=re.compile(r"^[A-Z_][A-Z0-9_]{0,127}$")
_SHA=re.compile(r"^[a-f0-9]{64}$")

def validate_environment(environment: Mapping[str,str], *, allowed: frozenset[str]) -> dict[str,str]:
    """Reject inherited, unexpected, oversized, or NUL-containing variables."""
    clean={}
    for key,value in environment.items():
        if not isinstance(key,str) or not _ENV.fullmatch(key) or key not in allowed:
            raise SandboxPolicyError("environment contains a non-allowlisted key")
        if not isinstance(value,str) or "\x00" in value or len(value)>8192:
            raise SandboxPolicyError("environment values must be bounded NUL-free strings")
        clean[key]=value
    return clean

def validate_labels(labels: Mapping[str,str]) -> dict[str,str]:
    """Validate bounded metadata labels and reject Docker-reserved namespaces."""
    if len(labels)>32:
        raise SandboxPolicyError("at most 32 sandbox labels are permitted")
    clean={}
    for key,value in labels.items():
        if not isinstance(key,str) or not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,62}",key):
            raise SandboxPolicyError("invalid sandbox label key")
        if key.startswith(("com.docker.","io.kubernetes.")):
            raise SandboxPolicyError("reserved label namespace")
        if not isinstance(value,str) or len(value)>256 or "\x00" in value:
            raise SandboxPolicyError("invalid sandbox label value")
        clean[key]=value
    return clean

def validate_mounts(mounts: Sequence[Mapping[str,object]]) -> tuple[()]:
    """The current scanner runtime deliberately supports no host mounts."""
    if mounts:
        raise SandboxPolicyError("host bind mounts and volumes are not supported")
    return ()

def validate_published_ports(ports: Sequence[object]) -> tuple[()]:
    """Prevent untrusted workloads from exposing services on host interfaces."""
    if ports:
        raise SandboxPolicyError("sandbox containers must not publish host ports")
    return ()

def validate_network_overrides(*, dns: Sequence[str]=(), extra_hosts: Sequence[str]=()) -> None:
    """Prevent DNS and hosts-file overrides from weakening network isolation."""
    if dns or extra_hosts:
        raise SandboxPolicyError("custom DNS and extra host mappings are forbidden")

def validate_seccomp_profile(profile: Mapping[str,object]) -> None:
    """Require an explicit default-deny seccomp policy and allow rules."""
    if profile.get("defaultAction")!="SCMP_ACT_ERRNO":
        raise SandboxPolicyError("seccomp profile must default-deny syscalls")
    calls=profile.get("syscalls")
    if not isinstance(calls,list) or not calls:
        raise SandboxPolicyError("seccomp profile must enumerate permitted syscalls")
    if any(not isinstance(x,Mapping) or x.get("action")!="SCMP_ACT_ALLOW" for x in calls):
        raise SandboxPolicyError("seccomp entries must be explicit allow rules")

def validate_capabilities(*, drop: Sequence[str], add: Sequence[str]=()) -> None:
    """Require every Linux capability dropped and forbid capability additions."""
    if "ALL" not in drop or add:
        raise SandboxPolicyError("sandbox must drop ALL capabilities and add none")

def validate_tmpfs_options(options: str, *, maximum_bytes: int=256*1024*1024) -> None:
    """Require noexec/nosuid/nodev and exactly one bounded tmpfs size."""
    parts=set(options.split(","))
    if not {"noexec","nosuid","nodev"}.issubset(parts):
        raise SandboxPolicyError("tmpfs requires noexec,nosuid,nodev")
    sizes=[p[5:] for p in parts if p.startswith("size=")]
    if len(sizes)!=1 or not sizes[0].isdigit() or not 1<=int(sizes[0])<=maximum_bytes:
        raise SandboxPolicyError("tmpfs must have one valid bounded size")

def validate_ulimits(ulimits: Mapping[str,tuple[int,int]]) -> None:
    """Permit only the runtime's conservative nofile and disabled core limits."""
    if set(ulimits)-{"nofile","core"}:
        raise SandboxPolicyError("unsupported sandbox ulimit")
    if ulimits.get("nofile")!=(1024,1024) or ulimits.get("core")!=(0,0):
        raise SandboxPolicyError("sandbox requires nofile=1024 and core=0")

def validate_command(command: Sequence[str]) -> tuple[str,...]:
    """Accept bounded argv tokens only; never interpret a shell command string."""
    if not command or len(command)>128:
        raise SandboxPolicyError("command must contain 1 to 128 arguments")
    result=[]
    for arg in command:
        if not isinstance(arg,str) or not arg or "\x00" in arg or len(arg)>4096:
            raise SandboxPolicyError("command arguments must be bounded NUL-free strings")
        result.append(arg)
    return tuple(result)

def validate_image_reference(image: str) -> str:
    """Accept only non-empty repository names pinned to lowercase SHA-256."""
    if not isinstance(image,str) or "@sha256:" not in image:
        raise SandboxPolicyError("image must be pinned by sha256 digest")
    name,digest=image.rsplit("@sha256:",1)
    if not name or not _SHA.fullmatch(digest) or any(c.isspace() for c in name) or name.startswith("-"):
        raise SandboxPolicyError("invalid immutable image reference")
    return image

def validate_resource_profile(limits: SandboxLimits) -> SandboxLimits:
    """Validate and return the immutable resource profile before execution."""
    if not isinstance(limits,SandboxLimits):
        raise SandboxPolicyError("limits must use SandboxLimits")
    limits.validate()
    return limits

def validate_timeout(seconds: int, *, maximum: int=900) -> int:
    """Reject bools, floats, and out-of-range wall-clock timeouts."""
    if type(seconds) is not int or not 1<=seconds<=maximum:
        raise SandboxPolicyError("timeout must be an integer within the allowed range")
    return seconds

def validate_output_limit(limit: int, *, maximum: int=16*1024*1024) -> int:
    """Bound captured output to prevent memory exhaustion by noisy workloads."""
    if type(limit) is not int or not 1<=limit<=maximum:
        raise SandboxPolicyError("output limit must be a bounded positive integer")
    return limit

def validate_workspace_path(path: str) -> str:
    """Accept normalized relative POSIX paths and reject traversal/drive paths."""
    if not isinstance(path,str) or not path or "\x00" in path or "\\" in path:
        raise SandboxPolicyError("invalid workspace path")
    candidate=PurePosixPath(path)
    if candidate.is_absolute() or any(p in {"",".",".."} for p in path.split("/")):
        raise SandboxPolicyError("workspace path must be normalized and relative")
    if candidate.parts and ":" in candidate.parts[0]:
        raise SandboxPolicyError("drive-qualified workspace paths are forbidden")
    return candidate.as_posix()

def validate_artifact(name: str, digest: str, size: int) -> tuple[str,str,int]:
    """Validate bounded artifact names, SHA-256 integrity identifiers, and size."""
    if not isinstance(name,str) or not _NAME.fullmatch(name):
        raise SandboxPolicyError("invalid artifact name")
    if not isinstance(digest,str) or not _SHA.fullmatch(digest):
        raise SandboxPolicyError("artifact digest must be lowercase SHA-256")
    if type(size) is not int or not 0<=size<=128*1024*1024:
        raise SandboxPolicyError("artifact size exceeds 128 MiB")
    return name,digest,size

def validate_archive_member(path: str) -> str:
    """Reject absolute, traversal, drive-qualified, and NUL archive entries."""
    return validate_workspace_path(path)

@dataclass(frozen=True,slots=True)
class RuntimeMetadata:
    container_id: str
    image_digest: str
    started_at_epoch_ms: int
    duration_ms: int
    def validate(self) -> RuntimeMetadata:
        if not re.fullmatch(r"[a-f0-9]{12,64}",self.container_id):
            raise SandboxPolicyError("invalid container identifier")
        validate_image_reference(self.image_digest)
        if type(self.started_at_epoch_ms) is not int or self.started_at_epoch_ms<=0:
            raise SandboxPolicyError("invalid runtime start timestamp")
        if type(self.duration_ms) is not int or not 0<=self.duration_ms<=900000:
            raise SandboxPolicyError("invalid runtime duration")
        return self

def validate_termination_grace(seconds: float) -> float:
    """Bound graceful shutdown before the runtime escalates to SIGKILL."""
    if isinstance(seconds,bool) or not isinstance(seconds,(int,float)) or not 0<=seconds<=10:
        raise SandboxPolicyError("termination grace must be between 0 and 10 seconds")
    return float(seconds)

def validate_runtime_request(*, image: str, command: Sequence[str], limits: SandboxLimits,
    environment: Mapping[str,str] | None=None, allowed_environment: frozenset[str]=frozenset(),
    mounts: Sequence[Mapping[str,object]]=(), published_ports: Sequence[object]=()
) -> tuple[str,tuple[str,...],SandboxLimits,dict[str,str]]:
    """Validate all untrusted request fields before any subprocess is created."""
    clean_image=validate_image_reference(image)
    clean_command=validate_command(command)
    clean_limits=validate_resource_profile(limits)
    clean_env=validate_environment(environment or {},allowed=allowed_environment)
    validate_mounts(mounts)
    validate_published_ports(published_ports)
    return clean_image,clean_command,clean_limits,clean_env

