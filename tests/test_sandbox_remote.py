import uuid

import pytest

from zyron_api.sandbox.remote import RemoteSandboxError, execute_remote_sandbox


@pytest.mark.asyncio
async def test_remote_client_fails_closed_without_mtls_configuration(monkeypatch):
    for name in (
        "ZYRON_SANDBOX_WORKER_URL", "ZYRON_SANDBOX_CA",
        "ZYRON_SANDBOX_CLIENT_CERT", "ZYRON_SANDBOX_CLIENT_KEY",
    ):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(RemoteSandboxError):
        await execute_remote_sandbox(
            job_id=str(uuid.uuid4()),
            image="registry.example/scanner@sha256:" + "a" * 64,
            command=("scanner",),
            workspace_archive=b"archive",
        )


@pytest.mark.asyncio
async def test_remote_client_rejects_non_uuid_job_id():
    with pytest.raises(ValueError):
        await execute_remote_sandbox(
            job_id="not-a-uuid",
            image="registry.example/scanner@sha256:" + "a" * 64,
            command=("scanner",),
            workspace_archive=b"archive",
        )
