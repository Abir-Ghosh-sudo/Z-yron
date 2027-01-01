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
import sqlite3
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import BoundedSemaphore, Lock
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
_MAX_CONNECTIONS = 8
_REQUEST_TIMEOUT_SECONDS = 10
_ACTIVE_JOB_IDS: set[str] = set()
_JOB_LOCK = Lock()


def _job_db() -> sqlite3.Connection:
    path = os.getenv("ZYRON_SANDBOX_JOB_DB", "/var/lib/zyron-sandbox/jobs.sqlite3")
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=10)
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=FULL")
    db.execute("CREATE TABLE IF NOT EXISTS sandbox_jobs (job_id TEXT PRIMARY KEY, status TEXT NOT NULL, lease_until INTEGER NOT NULL, updated_at INTEGER NOT NULL)")
    return db


def _claim_persistent_job(job_id: str) -> bool:
    now = int(time.time())
    with closing(_job_db()) as db, db:
        row = db.execute("SELECT status, lease_until FROM sandbox_jobs WHERE job_id = ?", (job_id,)).fetchone()
        if row and row[0] == "completed":
            return False
        if row and row[0] == "running" and row[1] > now:
            return False
        db.execute("INSERT INTO sandbox_jobs(job_id,status,lease_until,updated_at) VALUES(?,?,?,?) ON CONFLICT(job_id) DO UPDATE SET status=excluded.status, lease_until=excluded.lease_until, updated_at=excluded.updated_at", (job_id, "running", now + 3600, now))
        return True


def _recover_interrupted_jobs() -> int:
    """Release stale in-flight jobs after orphan cleanup on this worker host."""
    with closing(_job_db()) as db, db:
        cursor = db.execute("UPDATE sandbox_jobs SET status='interrupted', lease_until=0, updated_at=? WHERE status='running'", (int(time.time()),))
        return cursor.rowcount


def _complete_persistent_job(job_id: str) -> None:
    with closing(_job_db()) as db, db:
        db.execute("UPDATE sandbox_jobs SET status='completed', lease_until=0, updated_at=? WHERE job_id=? AND status='running'", (int(time.time()), job_id))


def _validate_image_provenance(image: str) -> None:
    allowed = {item.strip() for item in _required("ZYRON_SANDBOX_ALLOWED_IMAGES").split(",") if item.strip()}
    if image not in allowed:
        raise ValueError("image_digest_not_allowlisted")
    manifest_path = Path(_required("ZYRON_SANDBOX_IMAGE_SIGNATURES"))
    key_path = Path(_required("ZYRON_SANDBOX_IMAGE_PUBLIC_KEY"))
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    signature = manifest.get(image) if isinstance(manifest, dict) else None
    if not isinstance(signature, str):
        raise ValueError("image_signature_missing")
    try:
        import base64
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        public_key = serialization.load_pem_public_key(key_path.read_bytes())
        if not isinstance(public_key, Ed25519PublicKey):
            raise ValueError("image_provenance_key_must_be_ed25519")
        public_key.verify(base64.b64decode(signature, validate=True), image.encode("ascii"))
    except Exception as exc:
        raise ValueError("image_signature_invalid") from exc


def _cleanup_orphan_containers() -> None:
    """Remove only containers carrying the dedicated Z-yron ownership label."""
    import subprocess
    try:
        worker_id = _required("ZYRON_SANDBOX_WORKER_ID")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", worker_id):
            raise RuntimeError("sandbox worker identity is invalid")
        listed = subprocess.run(["docker", "ps", "-aq", "--filter", "label=com.zyron.managed=true", "--filter", "label=com.zyron.worker-id=" + worker_id], check=True, capture_output=True, text=True, timeout=10)
        ids = [item for item in listed.stdout.splitlines() if re.fullmatch(r"[a-f0-9]{12,64}", item)]
        if ids:
            subprocess.run(["docker", "rm", "--force", *ids], check=False, capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError("sandbox_orphan_cleanup_failed") from exc


def _certificate_common_names(certificate: dict[str, object]) -> frozenset[str]:
    """Extract the exact CN values from a verified peer certificate."""
    names: set[str] = set()
    for rdn in certificate.get("subject", ()):
        for key, value in rdn:
            if key == "commonName" and isinstance(value, str) and value:
                names.add(value)
    return frozenset(names)


def _client_is_allowed(certificate: dict[str, object], allowed: frozenset[str]) -> bool:
    return bool(allowed) and bool(_certificate_common_names(certificate) & allowed)


class _BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """Bound accepted handler threads independently of execution slots."""
    daemon_threads = True
    block_on_close = True

    def __init__(self, address: tuple[str, int], handler: type[BaseHTTPRequestHandler], allowed_clients: frozenset[str]):
        self.allowed_clients = allowed_clients
        self._connection_slots = BoundedSemaphore(_MAX_CONNECTIONS)
        super().__init__(address, handler)

    def process_request(self, request: object, client_address: object) -> None:
        if not self._connection_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._connection_slots.release()
            raise

    def process_request_thread(self, request: object, client_address: object) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._connection_slots.release()


def _required(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise RuntimeError(f"Missing required sandbox worker setting: {name}")
    return value


class _Handler(BaseHTTPRequestHandler):
    server_version = "ZyronSandboxWorker"
    sys_version = ""

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(_REQUEST_TIMEOUT_SECONDS)

    def _authorized_client(self) -> bool:
        certificate = self.connection.getpeercert()
        allowed = getattr(self.server, "allowed_clients", frozenset())
        return _client_is_allowed(certificate, allowed)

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
        if not self._authorized_client():
            self._reply(403, {"error": "client_identity_not_allowed"})
            return
        if self.path != "/health":
            self._reply(404, {"error": "not_found"})
            return
        self._reply(200, {"status": "ok", "service": "zyron-sandbox-worker"})

    def do_POST(self) -> None:
        if not self._authorized_client():
            self._reply(403, {"error": "client_identity_not_allowed"})
            return
        if self.path != "/v1/execute":
            self._reply(404, {"error": "not_found"})
            return
        if self.headers.get_content_type() != "application/json" or self.headers.get("Transfer-Encoding"):
            self._reply(400, {"error": "json_content_length_required"})
            return
        length = self.headers.get("Content-Length", "")
        if not length.isdigit() or not 1 <= int(length) <= _MAX_REQUEST:
            self._reply(413, {"error": "invalid_request_size"})
            return
        try:
            raw = self.rfile.read(int(length))
            if len(raw) != int(length):
                raise ValueError("incomplete_request_body")
            request = json.loads(raw)
            if not isinstance(request, dict) or set(request) != {"job_id", "image", "command", "workspace_tar_b64", "workspace_sha256"}:
                raise ValueError("invalid_request_schema")
            job_id = request["job_id"]
            if not isinstance(job_id, str) or not _JOB_ID.fullmatch(job_id):
                raise ValueError("invalid_job_id")
            UUID(job_id)
            image = request["image"]
            _validate_image_provenance(image)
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
            claimed = False
            try:
                if not _claim_persistent_job(job_id):
                    self._reply(409, {"error": "job_replay_or_already_running"})
                    return
                with _JOB_LOCK:
                    if job_id in _ACTIVE_JOB_IDS:
                        self._reply(409, {"error": "job_already_running"})
                        return
                    _ACTIVE_JOB_IDS.add(job_id)
                    claimed = True
                result_payload = self._execute(job_id, image, tuple(command), archive)
                _complete_persistent_job(job_id)
                self._reply(200, result_payload)
            finally:
                if claimed:
                    with _JOB_LOCK:
                        _ACTIVE_JOB_IDS.discard(job_id)
                _EXECUTION_SLOTS.release()
        except (KeyError, TypeError, ValueError, WorkspaceTransferError) as exc:
            self._reply(400, {"error": str(exc)[:160] or "invalid_request"})
        except Exception:
            self._reply(500, {"error": "sandbox_execution_failed"})

    def do_DELETE(self) -> None:
        if not self._authorized_client():
            self._reply(403, {"error": "client_identity_not_allowed"})
            return
        prefix = "/v1/jobs/"
        job_id = self.path[len(prefix):] if self.path.startswith(prefix) else ""
        if not _JOB_ID.fullmatch(job_id):
            self._reply(404, {"error": "not_found"})
            return
        try:
            UUID(job_id)
            import subprocess
            container_name = "zyron-" + job_id.replace("-", "")
            stopped = subprocess.run(
                ["docker", "kill", "--signal=KILL", container_name],
                capture_output=True, timeout=5, check=False,
            )
            if stopped.returncode != 0:
                self._reply(404, {"error": "job_not_running"})
                return
            self._reply(202, {"job_id": job_id, "status": "cancellation_requested"})
        except (OSError, subprocess.SubprocessError):
            self._reply(500, {"error": "cancellation_failed"})

    def _execute(self, job_id: str, image: str, command: tuple[str, ...], archive: bytes) -> dict[str, object]:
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
            return {
                "job_id": job_id,
                "exit_code": result.exit_code,
                "stdout_b64": base64.b64encode(result.stdout).decode("ascii"),
                "stderr_b64": base64.b64encode(result.stderr).decode("ascii"),
                "stdout_truncated": result.stdout_truncated,
                "stderr_truncated": result.stderr_truncated,
                "artifacts_b64": base64.b64encode(artifacts).decode("ascii"),
                "artifacts_sha256": hashlib.sha256(artifacts).hexdigest(),
            }


def main() -> None:
    host = os.getenv("ZYRON_SANDBOX_BIND", "0.0.0.0")
    port = int(os.getenv("ZYRON_SANDBOX_PORT", "9443"))
    cert = _required("ZYRON_SANDBOX_SERVER_CERT")
    key = _required("ZYRON_SANDBOX_SERVER_KEY")
    client_ca = _required("ZYRON_SANDBOX_CLIENT_CA")
    allowed_clients = frozenset(
        item.strip() for item in _required("ZYRON_SANDBOX_ALLOWED_CLIENT_CNS").split(",") if item.strip()
    )
    if not allowed_clients or any(len(item) > 128 for item in allowed_clients):
        raise RuntimeError("ZYRON_SANDBOX_ALLOWED_CLIENT_CNS must contain bounded client certificate CNs")
    _job_db().close()
    _cleanup_orphan_containers()
    _recover_interrupted_jobs()
    server = _BoundedThreadingHTTPServer((host, port), _Handler, allowed_clients)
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
