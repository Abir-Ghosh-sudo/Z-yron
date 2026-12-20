"""Owner-isolated findings and deterministic report endpoints."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field

from zyron_api.auth.dependencies import Principal, require_permissions
from zyron_api.auth.rbac import Permission
from zyron_api.persistence.audit import record_audit_event
from zyron_api.persistence.findings import list_scan_findings, summarize_findings, update_finding_status
from zyron_api.persistence.postgres import DatabaseNotConfigured
from zyron_api.persistence.scans import get_scan

router = APIRouter(prefix="/api/v1", tags=["findings-and-reports"])


class FindingRecord(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    finding_id: UUID
    scan_id: UUID
    agent_id: str
    category: str
    severity: Literal["info", "low", "medium", "high", "critical"]
    confidence: float = Field(ge=0, le=1)
    status: Literal["potential", "confirmed", "false_positive", "accepted_risk"]
    title: str
    target: str
    evidence: dict[str, Any]
    remediation: str | None = None
    created_at: datetime


class FindingStatusUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["potential", "confirmed", "false_positive", "accepted_risk"]


@router.get("/scans/{scan_id}/findings", response_model=list[FindingRecord])
async def get_findings(
    scan_id: UUID,
    limit: int = Query(default=200, ge=1, le=500),
    principal: Principal = Depends(require_permissions(Permission.FINDING_READ)),
) -> list[FindingRecord]:
    try:
        scan = await get_scan(scan_id=scan_id, requested_by=principal.user_id)
        if scan is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        rows = await list_scan_findings(scan_id=scan_id, requested_by=principal.user_id, limit=limit)
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Finding persistence is not configured") from None
    return [FindingRecord.model_validate(row) for row in rows]


@router.patch("/findings/{finding_id}", response_model=FindingRecord)
async def set_finding_status(
    finding_id: UUID,
    payload: FindingStatusUpdate,
    principal: Principal = Depends(require_permissions(Permission.FINDING_UPDATE)),
) -> FindingRecord:
    try:
        row = await update_finding_status(
            finding_id=finding_id, requested_by=principal.user_id, status=payload.status
        )
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Finding persistence is not configured") from None
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    if row is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    await record_audit_event(
        actor_id=principal.user_id, action="finding.status_update", resource_type="finding",
        resource_id=str(finding_id), outcome="completed", details={"status": payload.status},
    )
    return FindingRecord.model_validate(row)


@router.get("/scans/{scan_id}/report")
async def get_scan_report(
    scan_id: UUID,
    principal: Principal = Depends(require_permissions(Permission.FINDING_READ)),
) -> dict[str, Any]:
    try:
        scan = await get_scan(scan_id=scan_id, requested_by=principal.user_id)
        if scan is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        rows = await list_scan_findings(scan_id=scan_id, requested_by=principal.user_id, limit=500)
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Report persistence is not configured") from None
    return {
        "report_version": "1.0",
        "generated_at": datetime.now().astimezone().isoformat(),
        "scan": scan,
        "summary": summarize_findings(rows),
        "findings": [FindingRecord.model_validate(row).model_dump(mode="json") for row in rows],
        "limitations": ["This report contains persisted findings only; it does not imply unexecuted tests were run."],
    }
