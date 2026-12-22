"""mTLS HTTPS service running only on a dedicated sandbox worker host."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import re
import ssl
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import BoundedSemaphore
from uuid import UUID

from zyron_api.sandbox.policy import SandboxLimits
from zyron_api.sandbox.runtime import run_sandbox
from zyron_api.sandbox.transfer import (
    MAX_ARCHIVE_BYTES,
    WorkspaceTransferError,
    create_output_archive,
    extract_workspace,
    verify_digest,
)

_MAX_REQUEST = 48 * 1024 * 1024
_JOB_ID = re.compile(r"^[a-f0-9-]{36}$")
_EXECUTION_SLOTS = BoundedSemaphore(2)


def _required(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise RuntimeError(f"Missing required sandbox worker setting: {name}")
    return value


class _Handler(BaseHTTPRequestHandler):
    server_version = "ZyronSandboxWorker"
    sys_version = ""

    def log_message(self, _format: str, *_args: object) -> None:
        return

    def _reply(self, status: int, payload: dict[str, object]) -> None:
        body = json.dumps(payload, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path != "/health":
            self._reply(404, {"error": "not_found"})
            return
        self._reply(200, {"status": "ok", "service": "zyron-sandbox-worker"})

    def do_POST(self) -> None:
        if self.path != "/v1/execute":
            self._reply(404, {"error": "not_found"})
            return
        length = self.headers.get("Content-Length", "")
        if not length.isdigit() or not 1 <= int(length) <= _MAX_REQUEST:
            self._reply(413, {"error": "invalid_request_size"})
            return
        try:
            request = json.loads(self.rfile.read(int(length)))
            job_id = request["job_id"]
            if not isinstance(job_id, str) or not _JOB_ID.fullmatch(job_id):
                raise ValueError("invalid_job_id")
            UUID(job_id)
            image = request["image"]
            command = request["command"]
            archive = base64.b64decode(request["workspace_tar_b64"], validate=True)
            digest = request["workspace_sha256"]
            if len(archive) > MAX_ARCHIVE_BYTES:
                raise ValueError("workspace_checksum_or_size_invalid")
            verify_digest(archive, digest)
            if not isinstance(command, list) or not command:
                raise ValueError("invalid_command")
            if len(command) > 128 or any(not isinstance(arg, str) or not arg or len(arg) > 4096 for arg in command):
                raise ValueError("invalid_command")
            if not _EXECUTION_SLOTS.acquire(blocking=False):
                self._reply(429, {"error": "worker_at_capacity"})
                return
            try:
                self._execute(job_id, image, tuple(command), archive)
            finally:
                _EXECUTION_SLOTS.release()
        except (KeyError, TypeError, ValueError, WorkspaceTransferError) as exc:
            self._reply(400, {"error": str(exc)[:160] or "invalid_request"})
        except Exception:
            self._reply(500, {"error": "sandbox_execution_failed"})

    def _execute(self, job_id: str, image: str, command: tuple[str, ...], archive: bytes) -> None:
        with tempfile.TemporaryDirectory(prefix="zyron-sandbox-") as temporary:
            root = Path(temporary)
            workspace = root / "workspace"
            output = root / "output"
            output.mkdir(mode=0o700)
            output.chmod(0o777)
            extract_workspace(archive, workspace)
            result = asyncio.run(run_sandbox(
                image=image,
                command=command,
                container_name="zyron-" + job_id.replace("-", ""),
                limits=SandboxLimits(),
                output_limit_bytes=1_048_576,
                workspace_path=workspace,
                output_path=output,
            ))
            artifacts = create_output_archive(output)
            self._reply(200, {
                "job_id": job_id,
                "exit_code": result.exit_code,
                "stdout_b64": base64.b64encode(result.stdout).decode("ascii"),
                "stderr_b64": base64.b64encode(result.stderr).decode("ascii"),
                "stdout_truncated": result.stdout_truncated,
                "stderr_truncated": result.stderr_truncated,
                "artifacts_b64": base64.b64encode(artifacts).decode("ascii"),
                "artifacts_sha256": hashlib.sha256(artifacts).hexdigest(),
            })


def main() -> None:
    host = os.getenv("ZYRON_SANDBOX_BIND", "0.0.0.0")
    port = int(os.getenv("ZYRON_SANDBOX_PORT", "9443"))
    cert = _required("ZYRON_SANDBOX_SERVER_CERT")
    key = _required("ZYRON_SANDBOX_SERVER_KEY")
    client_ca = _required("ZYRON_SANDBOX_CLIENT_CA")
    server = ThreadingHTTPServer((host, port), _Handler)
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile=cert, keyfile=key)
    context.load_verify_locations(cafile=client_ca)
    context.verify_mode = ssl.CERT_REQUIRED
    server.socket = context.wrap_socket(server.socket, server_side=True)
    try:
        server.serve_forever(poll_interval=0.25)
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
