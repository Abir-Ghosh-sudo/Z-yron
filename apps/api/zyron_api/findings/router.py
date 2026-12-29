"""Owner-isolated findings and deterministic report endpoints."""
from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field

from zyron_api.auth.dependencies import Principal, require_permissions
from zyron_api.auth.rbac import Permission
from zyron_api.persistence.audit import list_scan_audit_events
from zyron_api.persistence.evidence import list_scan_evidence
from zyron_api.persistence.findings import (
    list_scan_findings,
    summarize_findings,
    update_finding_status,
)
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
        rows = await list_scan_findings(
            scan_id=scan_id, requested_by=principal.user_id, limit=limit
        )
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
    return FindingRecord.model_validate(row)


@router.get("/scans/{scan_id}/report")
async def get_scan_report(
    scan_id: UUID,
    principal: Principal = Depends(require_permissions(Permission.FINDING_READ)),
) -> dict[str, Any]:
    """Return an owner-scoped report with both findings and their supporting evidence."""
    try:
        scan = await get_scan(scan_id=scan_id, requested_by=principal.user_id)
        if scan is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        rows = await list_scan_findings(
            scan_id=scan_id, requested_by=principal.user_id, limit=500
        )
        evidence = await list_scan_evidence(
            scan_id=scan_id, requested_by=principal.user_id, limit=500
        )
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Report persistence is not configured") from None
    return {
        "report_version": "1.1",
        "generated_at": datetime.now(UTC).isoformat(),
        "scan": scan,
        "summary": summarize_findings(rows),
        "findings": [
            FindingRecord.model_validate(row).model_dump(mode="json") for row in rows
        ],
        "evidence": evidence,
        "coverage": {
            "persisted_findings": len(rows),
            "persisted_evidence_records": len(evidence),
            "findings_limit_reached": len(rows) == 500,
            "evidence_limit_reached": len(evidence) == 500,
            "scan_status": scan["status"],
        },
        "limitations": [
            "This report contains persisted findings and evidence only.",
            "A completed scan covers only the checks enabled and authorized in its immutable scope.",
            "A reached record limit means additional records may be omitted from this response.",
        ],
    }

@router.get("/scans/{scan_id}/audit")
async def get_scan_audit_trail(
    scan_id: UUID,
    limit: int = Query(default=200, ge=1, le=500),
    principal: Principal = Depends(require_permissions(Permission.FINDING_READ)),
) -> dict[str, Any]:
    """Expose the append-only scan evidence and finding audit history to its owner."""
    try:
        scan = await get_scan(scan_id=scan_id, requested_by=principal.user_id)
        if scan is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        events = await list_scan_audit_events(
            scan_id=str(scan_id), requested_by=principal.user_id, limit=limit,
        )
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Audit persistence is not configured") from None
    return {
        "scan_id": str(scan_id),
        "event_count": len(events),
        "limit": limit,
        "events": [
            {**event, "created_at": event["created_at"].isoformat()}
            for event in events
        ],
        "append_only": True,
    }

