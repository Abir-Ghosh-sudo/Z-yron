import hashlib
import io
import tarfile

import pytest

from zyron_api.sandbox.transfer import (
    WorkspaceTransferError,
    extract_workspace,
    verify_digest,
)


def _archive(name="src/main.py", data=b"print('ok')", kind=tarfile.REGTYPE):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz") as bundle:
        item = tarfile.TarInfo(name)
        item.type = kind
        item.size = len(data) if kind == tarfile.REGTYPE else 0
        bundle.addfile(item, io.BytesIO(data) if item.size else None)
    return stream.getvalue()


def test_extracts_regular_workspace_file(tmp_path):
    archive = _archive()
    assert extract_workspace(archive, tmp_path / "workspace") == 1
    assert (tmp_path / "workspace/src/main.py").read_bytes() == b"print('ok')"


@pytest.mark.parametrize("name", ["../escape", "/absolute", "C:/drive/file"])
def test_rejects_unsafe_archive_paths(tmp_path, name):
    with pytest.raises(WorkspaceTransferError):
        extract_workspace(_archive(name), tmp_path / "workspace")
    assert not (tmp_path / "escape").exists()


def test_rejects_symlink_entries(tmp_path):
    archive = _archive("../outside", kind=tarfile.SYMTYPE)
    with pytest.raises(WorkspaceTransferError):
        extract_workspace(archive, tmp_path / "workspace")


def test_verifies_workspace_checksum():
    payload = b"workspace"
    verify_digest(payload, hashlib.sha256(payload).hexdigest())
    with pytest.raises(WorkspaceTransferError):
        verify_digest(payload, "0" * 64)


def test_rejects_workspace_archive_digest_mismatch():
    from zyron_api.sandbox.transfer import verify_digest
    with pytest.raises(WorkspaceTransferError):
        verify_digest(b"data", "f" * 64)
