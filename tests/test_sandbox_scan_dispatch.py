from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import UUID

import pytest

from zyron_api.sandbox import scan_dispatch


@pytest.mark.asyncio
async def test_configured_sandbox_dispatch_is_bound_to_scan_attempt(monkeypatch):
    target = SimpleNamespace(origin="https://staging.example.test")
    snapshot = SimpleNamespace(
        snapshot_id="scope-1",
        targets=(target,),
        authorization=SimpleNamespace(valid_until=datetime.now(UTC) + timedelta(hours=1)),
        request_rate_per_minute=12,
    )
    scan = {
        "scan_id": "00000000-0000-0000-0000-000000000001",
        "attempt_count": 2,
    }
    monkeypatch.setenv("ZYRON_SANDBOX_SCAN_ENABLED", "1")
    monkeypatch.setenv("ZYRON_SANDBOX_SCAN_IMAGE", "registry.example/scanner@sha256:" + "a" * 64)
    monkeypatch.setenv("ZYRON_SANDBOX_SCAN_COMMAND", json.dumps(["scanner", "--input", "/workspace/scan-context.json"]))
    calls = {}
    async def remote(**kwargs):
        calls.update(kwargs)
        return {
            "exit_code": 0, "stdout": b"ok", "stderr": b"",
            "artifacts": b"artifact", "stdout_truncated": False, "stderr_truncated": False,
        }
    evidence = []
    async def record(**kwargs):
        evidence.append(kwargs)
    monkeypatch.setattr(scan_dispatch, "execute_remote_sandbox", remote)
    monkeypatch.setattr(scan_dispatch, "record_scan_evidence", record)

    result = await scan_dispatch.execute_configured_sandbox_scan(scan, snapshot)
    assert result["exit_code"] == 0
    assert calls["job_id"] != scan["scan_id"]
    assert calls["image"].endswith("a" * 64)
    assert len(evidence) == 1
    assert evidence[0]["target_origin"] == target.origin
    assert evidence[0]["outcome"] == "observed"


@pytest.mark.asyncio
async def test_sandbox_dispatch_is_disabled_by_default(monkeypatch):
    monkeypatch.delenv("ZYRON_SANDBOX_SCAN_ENABLED", raising=False)
    assert await scan_dispatch.execute_configured_sandbox_scan({}, None) is None


def test_sandbox_dispatch_rejects_shell_entrypoints(monkeypatch):
    monkeypatch.setenv("ZYRON_SANDBOX_SCAN_ENABLED", "1")
    monkeypatch.setenv("ZYRON_SANDBOX_SCAN_COMMAND", json.dumps(["sh", "-c", "echo unsafe"]))
    with pytest.raises(RuntimeError, match="Shell entrypoints"):
        scan_dispatch._configured_command()
