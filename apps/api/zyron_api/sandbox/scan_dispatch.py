"""Optional queue-integrated execution of a configured scanner in the remote sandbox."""
from __future__ import annotations

import hashlib
import io
import json
import os
import tarfile
from typing import Any
from uuid import UUID, uuid5

from zyron_api.persistence.evidence import record_scan_evidence
from zyron_api.sandbox.remote import execute_remote_sandbox

_CHECK_ID = "ZY-SANDBOX-SCANNER-001"


def _configured_command() -> tuple[str, ...] | None:
    if os.getenv("ZYRON_SANDBOX_SCAN_ENABLED", "").lower() not in {"1", "true", "yes"}:
        return None
    raw = os.getenv("ZYRON_SANDBOX_SCAN_COMMAND", "")
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError("ZYRON_SANDBOX_SCAN_COMMAND must be a JSON string array") from exc
    if not isinstance(value, list) or not 1 <= len(value) <= 64:
        raise RuntimeError("Sandbox scanner command must contain 1 to 64 arguments")
    if any(not isinstance(item, str) or not item or len(item) > 2048 for item in value):
        raise RuntimeError("Sandbox scanner command contains invalid arguments")
    if value[0].rsplit("/", 1)[-1].lower() in {"sh", "bash", "zsh", "cmd", "powershell"}:
        raise RuntimeError("Shell entrypoints are not permitted for configured sandbox scanners")
    return tuple(value)


def _context_archive(context: dict[str, Any]) -> bytes:
    raw = json.dumps(context, sort_keys=True, separators=(",", ":")).encode("utf-8")
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as bundle:
        info = tarfile.TarInfo("scan-context.json")
        info.size = len(raw)
        info.mode = 0o444
        bundle.addfile(info, io.BytesIO(raw))
    return buffer.getvalue()


async def execute_configured_sandbox_scan(scan: dict[str, Any], snapshot: Any) -> dict[str, Any] | None:
    """Dispatch one immutable, scope-bound scan context through the leased scan worker."""
    command = _configured_command()
    if command is None:
        return None
    image = os.getenv("ZYRON_SANDBOX_SCAN_IMAGE", "").strip()
    if not image:
        raise RuntimeError("ZYRON_SANDBOX_SCAN_IMAGE is required when sandbox scanning is enabled")
    scan_uuid = UUID(str(scan["scan_id"]))
    attempt = scan.get("attempt_count", 1)
    if type(attempt) is not int or not 1 <= attempt <= 10:
        raise RuntimeError("Sandbox scan attempt is invalid")
    job_id = str(uuid5(scan_uuid, f"zyron-sandbox-attempt:{attempt}"))
    context = {
        "scan_id": str(scan_uuid),
        "scope_snapshot_id": snapshot.snapshot_id,
        "attempt": attempt,
        "authorized_origins": [target.origin for target in snapshot.targets],
        "authorization_valid_until": snapshot.authorization.valid_until.isoformat(),
        "request_rate_per_minute": snapshot.request_rate_per_minute,
    }
    result = await execute_remote_sandbox(
        job_id=job_id, image=image, command=command,
        workspace_archive=_context_archive(context),
    )
    artifact_digest = hashlib.sha256(result["artifacts"]).hexdigest()
    details = {
        "job_id": job_id,
        "exit_code": result["exit_code"],
        "stdout_sha256": hashlib.sha256(result["stdout"]).hexdigest(),
        "stderr_sha256": hashlib.sha256(result["stderr"]).hexdigest(),
        "artifacts_sha256": artifact_digest,
        "artifact_bytes": len(result["artifacts"]),
        "stdout_truncated": result["stdout_truncated"],
        "stderr_truncated": result["stderr_truncated"],
        "execution_boundary": "remote-mtls-docker-network-none",
        "output_is_untrusted": True,
        "findings_confirmed": False,
    }
    outcome = "observed" if result["exit_code"] == 0 else "error"
    for target in snapshot.targets:
        await record_scan_evidence(
            scan_id=scan_uuid, target_origin=target.origin,
            check_id=_CHECK_ID, outcome=outcome, details=details,
        )
    return details
