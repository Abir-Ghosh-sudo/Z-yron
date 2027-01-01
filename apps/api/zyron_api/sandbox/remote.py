"""mTLS client for a dedicated, separately-hosted sandbox worker."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import asyncio
from contextlib import suppress
from urllib.parse import urlsplit
from typing import Any

import httpx

_JOB_ID = re.compile(r"^[a-f0-9-]{36}$")


class RemoteSandboxError(RuntimeError):
    """Raised when the remote sandbox worker rejects or cannot complete a job."""


async def execute_remote_sandbox(
    *,
    job_id: str,
    image: str,
    command: tuple[str, ...],
    workspace_archive: bytes,
) -> dict[str, Any]:
    """Submit one bounded workspace over mutually authenticated TLS."""
    if not _JOB_ID.fullmatch(job_id):
        raise ValueError("job_id must be a UUID")
    endpoint = os.getenv("ZYRON_SANDBOX_WORKER_URL", "").rstrip("/")
    ca = os.getenv("ZYRON_SANDBOX_CA", "")
    cert = os.getenv("ZYRON_SANDBOX_CLIENT_CERT", "")
    key = os.getenv("ZYRON_SANDBOX_CLIENT_KEY", "")
    if not all((endpoint, ca, cert, key)):
        raise RemoteSandboxError("Remote sandbox mTLS configuration is incomplete")
    parsed_endpoint = urlsplit(endpoint)
    if (parsed_endpoint.scheme != "https" or not parsed_endpoint.hostname or parsed_endpoint.username
            or parsed_endpoint.password or parsed_endpoint.query or parsed_endpoint.fragment):
        raise RemoteSandboxError("Remote sandbox endpoint must be an HTTPS URL without credentials or query parameters")
    if len(workspace_archive) > 32 * 1024 * 1024:
        raise ValueError("workspace archive exceeds 32 MiB")
    payload = {
        "job_id": job_id,
        "image": image,
        "command": list(command),
        "workspace_sha256": hashlib.sha256(workspace_archive).hexdigest(),
        "workspace_tar_b64": base64.b64encode(workspace_archive).decode("ascii"),
    }
    timeout = httpx.Timeout(connect=5, read=930, write=30, pool=5)
    try:
        async with httpx.AsyncClient(
            verify=ca, cert=(cert, key), timeout=timeout, follow_redirects=False
        ) as client:
            try:
                async with client.stream("POST", endpoint + "/v1/execute", json=payload) as response:
                    response.raise_for_status()
                    declared = response.headers.get("content-length")
                    if declared is not None and (not declared.isdigit() or int(declared) > 48 * 1024 * 1024):
                        raise RemoteSandboxError("Sandbox worker response exceeds the transfer limit")
                    chunks: list[bytes] = []
                    received = 0
                    async for chunk in response.aiter_bytes():
                        received += len(chunk)
                        if received > 48 * 1024 * 1024:
                            raise RemoteSandboxError("Sandbox worker response exceeds the transfer limit")
                        chunks.append(chunk)
                    result = httpx.Response(200, content=b"".join(chunks)).json()
            except asyncio.CancelledError:
                with suppress(Exception):
                    await asyncio.shield(client.delete(endpoint + "/v1/jobs/" + job_id, timeout=5))
                raise
    except (httpx.HTTPError, ValueError) as exc:
        raise RemoteSandboxError("Sandbox worker request failed") from exc
    if not isinstance(result, dict) or result.get("job_id") != job_id:
        raise RemoteSandboxError("Sandbox worker returned an invalid response")
    try:
        artifacts = base64.b64decode(result["artifacts_b64"], validate=True)
        expected = result["artifacts_sha256"]
        if not hmac.compare_digest(hashlib.sha256(artifacts).hexdigest(), expected):
            raise ValueError("artifact checksum mismatch")
        stdout = base64.b64decode(result["stdout_b64"], validate=True)
        stderr = base64.b64decode(result["stderr_b64"], validate=True)
        exit_code = result["exit_code"]
        if type(exit_code) is not int or len(stdout) > 1_048_576 or len(stderr) > 1_048_576:
            raise ValueError("invalid worker result bounds")
    except (KeyError, TypeError, ValueError) as exc:
        raise RemoteSandboxError("Sandbox worker returned an invalid result payload") from exc
    return {
        "job_id": job_id,
        "exit_code": exit_code,
        "stdout": stdout,
        "stderr": stderr,
        "artifacts": artifacts,
        "stdout_truncated": bool(result.get("stdout_truncated")),
        "stderr_truncated": bool(result.get("stderr_truncated")),
    }
