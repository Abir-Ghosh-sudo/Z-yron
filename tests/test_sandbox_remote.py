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


@pytest.mark.asyncio
async def test_remote_client_rejects_plaintext_or_credentialed_endpoint(monkeypatch):
    monkeypatch.setenv("ZYRON_SANDBOX_WORKER_URL", "http://worker.internal")
    monkeypatch.setenv("ZYRON_SANDBOX_CA", "/tmp/ca.pem")
    monkeypatch.setenv("ZYRON_SANDBOX_CLIENT_CERT", "/tmp/client.crt")
    monkeypatch.setenv("ZYRON_SANDBOX_CLIENT_KEY", "/tmp/client.key")
    with pytest.raises(RemoteSandboxError, match="HTTPS"):
        await execute_remote_sandbox(
            job_id=str(uuid.uuid4()), image="registry.example/scanner@sha256:" + "a" * 64,
            command=("scanner",), workspace_archive=b"archive",
        )


@pytest.mark.asyncio
async def test_remote_client_rejects_endpoint_userinfo_and_query(monkeypatch):
    monkeypatch.setenv("ZYRON_SANDBOX_WORKER_URL", "https://user:pass@worker.internal?token=secret")
    monkeypatch.setenv("ZYRON_SANDBOX_CA", "/tmp/ca.pem")
    monkeypatch.setenv("ZYRON_SANDBOX_CLIENT_CERT", "/tmp/client.crt")
    monkeypatch.setenv("ZYRON_SANDBOX_CLIENT_KEY", "/tmp/client.key")
    with pytest.raises(RemoteSandboxError, match="HTTPS"):
        await execute_remote_sandbox(
            job_id=str(uuid.uuid4()), image="registry.example/scanner@sha256:" + "a" * 64,
            command=("scanner",), workspace_archive=b"archive",
        )
