from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import UUID

import pytest
from fastapi import HTTPException

from zyron_api.scans import dependency_analysis_router as route
from zyron_api.security_testing.router import DependencyAnalysisRequest

SCAN_ID = UUID("12345678-1234-5678-1234-567812345678")
PROJECT_ID = UUID("87654321-4321-8765-4321-876543210987")


def valid_snapshot():
    return SimpleNamespace(
        owner_id="owner-1",
        project_id=PROJECT_ID,
        snapshot_id="scope-immutable-123",
        authorization=SimpleNamespace(valid_until=datetime.now(UTC) + timedelta(hours=1)),
    )


@pytest.mark.asyncio
async def test_scan_dependency_analysis_persists_only_exact_osv_version_matches(monkeypatch):
    snapshot = valid_snapshot()
    calls = {"findings": [], "audit": [], "queries": []}

    async def get_scan(**kwargs):
        assert kwargs == {"scan_id": SCAN_ID, "requested_by": "owner-1"}
        return {"scan_id": SCAN_ID, "scope_snapshot_id": snapshot.snapshot_id, "status": "completed"}

    async def get_scope(snapshot_id, *, owner_id):
        assert snapshot_id == snapshot.snapshot_id and owner_id == "owner-1"
        return snapshot

    async def get_project(*, project_id, owner_id):
        assert project_id == PROJECT_ID and owner_id == "owner-1"
        return {
            "project_id": PROJECT_ID,
            "authorization_status": "attested",
            "authorization_valid_until": datetime.now(UTC) + timedelta(hours=1),
        }

    async def query(packages):
        calls["queries"].extend(packages)
        return [[SimpleNamespace(
            advisory_id="GHSA-test-1234",
            title="Test advisory",
            severity="high",
            cwes=["CWE-89"],
            references=["https://example.test/advisory"],
            affected=[{
                "ecosystem": "PyPI",
                "name": "demo-package",
                "ranges": [{"type": "ECOSYSTEM", "events": [
                    {"introduced": "1.0.0"}, {"fixed": "1.5.0"}
                ]}],
            }],
        )] for _ in packages]

    async def record_finding(**kwargs):
        calls["findings"].append(kwargs)
        return True

    async def audit(**kwargs):
        calls["audit"].append(kwargs)

    monkeypatch.setattr(route, "get_scan", get_scan)
    monkeypatch.setattr(route, "get_scope_snapshot", get_scope)
    monkeypatch.setattr(route, "get_project", get_project)
    monkeypatch.setattr(route, "query_osv_batch", query)
    monkeypatch.setattr(route, "record_pipeline_finding", record_finding)
    monkeypatch.setattr(route, "record_audit_event", audit)

    payload = DependencyAnalysisRequest(files=[{
        "path": "requirements.txt",
        "content": "demo-package==1.2.0\nother-package>=2.0\n",
    }], query_osv=True)

    result = await route.analyze_scan_dependencies(
        SCAN_ID, payload, SimpleNamespace(user_id="owner-1")
    )

    assert result["dependency_count"] == 2
    assert result["osv_queries"] == 1
    assert result["findings_persisted"] == 1
    assert len(result["matched_advisories"]) == 1
    assert calls["queries"][0]["version"] == "1.2.0"
    finding = calls["findings"][0]
    assert finding["status"] == "potential"
    assert finding["severity"] == "high"
    assert finding["evidence"]["version_match"] is True
    assert finding["target"] == "package://PyPI/demo-package@1.2.0"
    assert calls["audit"][0]["action"] == "scan.dependency_analysis"


@pytest.mark.asyncio
async def test_scan_dependency_analysis_does_not_query_unresolved_ranges(monkeypatch):
    snapshot = valid_snapshot()

    async def get_scan(**_):
        return {"scope_snapshot_id": snapshot.snapshot_id, "status": "completed"}

    async def get_scope(*_args, **_kwargs):
        return snapshot

    async def get_project(**_):
        return {
            "authorization_status": "attested",
            "authorization_valid_until": datetime.now(UTC) + timedelta(hours=1),
        }

    async def should_not_query(_):
        raise AssertionError("OSV must not be queried for unresolved version ranges")

    async def audit(**_):
        return None

    monkeypatch.setattr(route, "get_scan", get_scan)
    monkeypatch.setattr(route, "get_scope_snapshot", get_scope)
    monkeypatch.setattr(route, "get_project", get_project)
    monkeypatch.setattr(route, "query_osv_batch", should_not_query)
    monkeypatch.setattr(route, "record_audit_event", audit)

    payload = DependencyAnalysisRequest(
        files=[{"path": "requirements.txt", "content": "demo-package>=1.0"}],
        query_osv=True,
    )
    result = await route.analyze_scan_dependencies(
        SCAN_ID, payload, SimpleNamespace(user_id="owner-1")
    )
    assert result["osv_queries"] == 0
    assert result["matched_advisories"] == []
    assert result["advisory_status"] == "matched"


@pytest.mark.asyncio
async def test_scan_dependency_analysis_rejects_expired_scope(monkeypatch):
    snapshot = valid_snapshot()
    snapshot.authorization.valid_until = datetime.now(UTC) - timedelta(seconds=1)

    async def get_scan(**_):
        return {"scope_snapshot_id": snapshot.snapshot_id, "status": "completed"}

    async def get_scope(*_args, **_kwargs):
        return snapshot

    monkeypatch.setattr(route, "get_scan", get_scan)
    monkeypatch.setattr(route, "get_scope_snapshot", get_scope)

    payload = DependencyAnalysisRequest(
        files=[{"path": "requirements.txt", "content": "demo-package==1.2.0"}]
    )
    with pytest.raises(HTTPException) as exc:
        await route.analyze_scan_dependencies(
            SCAN_ID, payload, SimpleNamespace(user_id="owner-1")
        )
    assert exc.value.status_code == 403


def test_scan_dependency_analysis_route_is_registered():
    from zyron_api.main import app

    assert "/api/v1/scans/{scan_id}/dependency-analysis" in {
        item.path for item in app.routes
    }
