"""Bounded, path-safe workspace archive handling for the isolated sandbox worker."""
from __future__ import annotations

import hashlib
import hmac
import io
import tarfile
from pathlib import Path, PurePosixPath

MAX_ARCHIVE_BYTES = 32 * 1024 * 1024
MAX_EXPANDED_BYTES = 64 * 1024 * 1024
MAX_FILES = 2_000


class WorkspaceTransferError(ValueError):
    """Raised when an uploaded or generated workspace archive is unsafe."""


def verify_digest(data: bytes, expected_sha256: str) -> None:
    if len(data) > MAX_ARCHIVE_BYTES:
        raise WorkspaceTransferError("Workspace archive exceeds the transfer limit")
    actual = hashlib.sha256(data).hexdigest()
    if not isinstance(expected_sha256, str) or not hmac.compare_digest(actual, expected_sha256):
        raise WorkspaceTransferError("Workspace archive checksum mismatch")


def _safe_member_name(name: str) -> PurePosixPath:
    if not isinstance(name, str) or not name or "\x00" in name or len(name) > 1024:
        raise WorkspaceTransferError("Invalid workspace archive path")
    path = PurePosixPath(name)
    if path.is_absolute() or any(part in {"", ".", ".."} for part in path.parts):
        raise WorkspaceTransferError("Workspace archive contains an unsafe path")
    if path.parts and ":" in path.parts[0]:
        raise WorkspaceTransferError("Workspace archive contains a drive-qualified path")
    return path


def extract_workspace(archive: bytes, destination: Path) -> int:
    """Extract only regular files/directories, without tarfile.extract path traversal."""
    if not archive or len(archive) > MAX_ARCHIVE_BYTES:
        raise WorkspaceTransferError("Workspace archive size is invalid")
    root = destination.resolve()
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    root.chmod(0o755)
    count = 0
    expanded = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as bundle:
            for member in bundle:
                count += 1
                if count > MAX_FILES:
                    raise WorkspaceTransferError("Workspace contains too many entries")
                relative = _safe_member_name(member.name)
                target = root.joinpath(*relative.parts)
                if member.isdir():
                    target.mkdir(mode=0o755, parents=True, exist_ok=True)
                    target.chmod(0o555)
                    continue
                if not member.isfile():
                    raise WorkspaceTransferError("Workspace may contain only regular files and directories")
                if member.size < 0 or member.size > MAX_EXPANDED_BYTES:
                    raise WorkspaceTransferError("Workspace file size is invalid")
                expanded += member.size
                if expanded > MAX_EXPANDED_BYTES:
                    raise WorkspaceTransferError("Expanded workspace exceeds the size limit")
                target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                target.parent.chmod(0o555)
                resolved_parent = target.parent.resolve()
                if resolved_parent != root and root not in resolved_parent.parents:
                    raise WorkspaceTransferError("Workspace path escapes its root")
                source = bundle.extractfile(member)
                if source is None:
                    raise WorkspaceTransferError("Workspace archive contains an unreadable file")
                with source, target.open("xb") as output:
                    remaining = member.size
                    while remaining:
                        chunk = source.read(min(65_536, remaining))
                        if not chunk:
                            raise WorkspaceTransferError("Workspace archive ended unexpectedly")
                        output.write(chunk)
                        remaining -= len(chunk)
                target.chmod(0o444)
        # Make directories read-only only after every child has been written.
        for directory in sorted((item for item in root.rglob("*") if item.is_dir()), key=lambda item: len(item.parts), reverse=True):
            directory.chmod(0o555)
    except (tarfile.TarError, OSError) as exc:
        if isinstance(exc, WorkspaceTransferError):
            raise
        raise WorkspaceTransferError("Workspace archive could not be safely extracted") from exc
    return count


def create_output_archive(source: Path, *, max_bytes: int = 16 * 1024 * 1024) -> bytes:
    """Package regular output files only; reject symlinks and enforce a strict byte cap."""
    root = source.resolve()
    buffer = io.BytesIO()
    total = 0
    count = 0
    with tarfile.open(fileobj=buffer, mode="w:gz") as bundle:
        for path in sorted(root.rglob("*")):
            if path.is_symlink():
                raise WorkspaceTransferError("Sandbox output contains a symlink")
            if path.is_dir():
                continue
            if not path.is_file():
                raise WorkspaceTransferError("Sandbox output contains a special file")
            relative = path.relative_to(root).as_posix()
            _safe_member_name(relative)
            size = path.stat().st_size
            total += size
            count += 1
            if total > max_bytes or count > MAX_FILES:
                raise WorkspaceTransferError("Sandbox output exceeds artifact limits")
            bundle.add(path, arcname=relative, recursive=False)
    result = buffer.getvalue()
    if len(result) > MAX_ARCHIVE_BYTES:
        raise WorkspaceTransferError("Compressed sandbox output exceeds transfer limit")
    return result
