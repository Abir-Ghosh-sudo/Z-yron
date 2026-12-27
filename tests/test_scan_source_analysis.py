from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import UUID

import pytest
from fastapi import HTTPException

from zyron_api.scans import source_analysis_router as route
from zyron_api.security_testing.models import SourceAnalysisRequest


SCAN_ID = UUID("12345678-1234-5678-1234-567812345678")
PROJECT_ID = UUID("87654321-4321-8765-4321-876543210987")


def valid_snapshot(owner: str = "owner-1"):
    return SimpleNamespace(
        owner_id=owner,
        project_id=PROJECT_ID,
        snapshot_id="scope-immutable-123",
        authorization=SimpleNamespace(
            valid_until=datetime.now(UTC) + timedelta(hours=1)
        ),
    )


@pytest.mark.asyncio
async def test_scan_source_analysis_persists_only_bounded_potential_evidence(monkeypatch):
    calls = {"evidence": [], "findings": [], "audit": []}

    async def get_scan(**kwargs):
        assert kwargs == {"scan_id": SCAN_ID, "requested_by": "owner-1"}
        return {"scan_id": SCAN_ID, "scope_snapshot_id": "scope-immutable-123"}

    async def get_scope(snapshot_id, *, owner_id):
        assert snapshot_id == "scope-immutable-123"
        assert owner_id == "owner-1"
        return valid_snapshot()

    async def record_evidence(**kwargs):
        calls["evidence"].append(kwargs)
        return True

    async def record_finding(**kwargs):
        calls["findings"].append(kwargs)
        return True

    async def audit(**kwargs):
        calls["audit"].append(kwargs)

    monkeypatch.setattr(route, "get_scan", get_scan)
    monkeypatch.setattr(route, "get_scope_snapshot", get_scope)
    monkeypatch.setattr(route, "record_normalized_evidence", record_evidence)
    monkeypatch.setattr(route, "record_pipeline_finding", record_finding)
    monkeypatch.setattr(route, "record_audit_event", audit)

    payload = SourceAnalysisRequest(files=[
        {"path": "src/app.py", "content": "value = eval(user_input)\n"}
    ])
    result = await route.analyze_scan_source(
        SCAN_ID, payload, SimpleNamespace(user_id="owner-1")
    )

    assert result["findings_detected"] == 1
    assert result["findings_persisted"] == 1
    assert result["evidence_persisted"] == 1
    assert result["status"] == "potential_only"
    finding = calls["findings"][0]
    assert finding["status"] == "potential"
    assert finding["confidence"] <= 0.69
    assert finding["target"] == "src/app.py"
    assert "excerpt" not in finding["evidence"]
    assert calls["evidence"][0]["evidence"].independent_verification == "not_verified"
    assert calls["audit"][0]["action"] == "scan.source_analysis"


@pytest.mark.asyncio
async def test_scan_source_analysis_rejects_scope_owner_mismatch(monkeypatch):
    async def get_scan(**_kwargs):
        return {"scan_id": SCAN_ID, "scope_snapshot_id": "scope-immutable-123"}

    async def get_scope(*_args, **_kwargs):
        return valid_snapshot(owner="someone-else")

    monkeypatch.setattr(route, "get_scan", get_scan)
    monkeypatch.setattr(route, "get_scope_snapshot", get_scope)

    payload = SourceAnalysisRequest(files=[
        {"path": "src/app.py", "content": "print('safe')"}
    ])
    with pytest.raises(HTTPException) as exc:
        await route.analyze_scan_source(
            SCAN_ID, payload, SimpleNamespace(user_id="owner-1")
        )
    assert exc.value.status_code == 404


@pytest.mark.asyncio
async def test_scan_source_analysis_rejects_expired_scope(monkeypatch):
    async def get_scan(**_kwargs):
        return {"scan_id": SCAN_ID, "scope_snapshot_id": "scope-immutable-123"}

    expired = valid_snapshot()
    expired.authorization.valid_until = datetime.now(UTC) - timedelta(seconds=1)

    async def get_scope(*_args, **_kwargs):
        return expired

    monkeypatch.setattr(route, "get_scan", get_scan)
    monkeypatch.setattr(route, "get_scope_snapshot", get_scope)

    payload = SourceAnalysisRequest(files=[
        {"path": "src/app.py", "content": "print('safe')"}
    ])
    with pytest.raises(HTTPException) as exc:
        await route.analyze_scan_source(
            SCAN_ID, payload, SimpleNamespace(user_id="owner-1")
        )
    assert exc.value.status_code == 403
