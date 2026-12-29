"""Authenticated assessment queue and lifecycle endpoints."""
from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict

from zyron_api.auth.dependencies import Principal, require_permissions
from zyron_api.auth.rbac import Permission
from zyron_api.persistence.postgres import DatabaseNotConfigured, get_scope_snapshot
from zyron_api.persistence.scans import (
    cancel_queued_scan,
    create_scan,
    get_scan,
    list_scans,
)
from zyron_api.persistence.scan_tasks import list_scan_tasks
from zyron_api.scans.planner import build_scan_plan

router = APIRouter(prefix="/api/v1/scans", tags=["assessment-lifecycle"])


class ScanRecord(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    scan_id: UUID
    scope_snapshot_id: str
    status: Literal["queued", "planning", "running", "validating", "completed", "failed", "cancelled"]
    requested_by: str
    created_at: datetime
    started_at: datetime | None = None
    finished_at: datetime | None = None
    error_code: str | None = None


class CreateScanRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scope_snapshot_id: str


@router.get("/plan/{scope_snapshot_id}")
async def preview_assessment_plan(
    scope_snapshot_id: str,
    principal: Principal = Depends(require_permissions(Permission.SCAN_CREATE)),
) -> dict[str, object]:
    """Preview scanner selection and unsupported coverage for an owned immutable scope."""
    try:
        snapshot = await get_scope_snapshot(scope_snapshot_id, owner_id=principal.user_id)
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Scope persistence is not configured") from None
    if snapshot is None:
        raise HTTPException(status_code=404, detail="Authorized scope not found")
    if snapshot.authorization.valid_until <= datetime.now().astimezone():
        raise HTTPException(status_code=403, detail="Scope authorization has expired")
    plan = build_scan_plan(snapshot)
    return {
        "scope_snapshot_id": plan.scope_snapshot_id,
        "targets": list(plan.targets),
        "authorized_modes": list(plan.authorized_modes),
        "coverage": plan.coverage,
        "unsupported_techniques": list(plan.unsupported_techniques),
        "tasks": [
            {
                "task_id": task.task_id,
                "kind": task.kind,
                "target_origin": task.target_origin,
                "technique_ids": list(task.technique_ids),
                "tool_id": task.tool_id,
                "status": task.status,
                "reason": task.reason,
            }
            for task in plan.tasks
        ],
        "limitations": [
            "Passive HTTP metadata checks and a bounded non-destructive DAST adapter are executable.",
            "The DAST adapter sends one CORS preflight and two API-schema discovery GET requests; it does not follow redirects, send credentials, submit payloads, or read response bodies.",
            "SQLi, XSS, SSRF, authorization bypass and state-changing tests remain unsupported. Playwright browser discovery requires both browser and staging scope categories; credentialed login is an explicit browser API action and also requires staging authorization.",
            "A planned task is not a claim that a technique has been tested or confirmed.",
        ],
    }


@router.get("/{scan_id}/tasks")
async def read_scan_tasks(
    scan_id: UUID,
    principal: Principal = Depends(require_permissions(Permission.SCAN_READ)),
) -> list[dict[str, object]]:
    """Return the owner-scoped scanner/agent task execution ledger."""
    try:
        rows = await list_scan_tasks(scan_id=scan_id, requested_by=principal.user_id)
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Scanner task persistence is not configured") from None
    return rows


@router.post("", response_model=ScanRecord, status_code=status.HTTP_201_CREATED)
async def enqueue_assessment(
    payload: CreateScanRequest,
    principal: Principal = Depends(require_permissions(Permission.SCAN_CREATE)),
) -> ScanRecord:
    try:
        row = await create_scan(
            scope_snapshot_id=payload.scope_snapshot_id,
            requested_by=principal.user_id,
        )
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Assessment persistence is not configured") from None
    if row is None:
        raise HTTPException(
            status_code=404,
            detail="An owned scope with current authorization was not found",
        )
    return ScanRecord.model_validate(row)


@router.get("", response_model=list[ScanRecord])
async def get_assessments(
    limit: int = Query(default=30, ge=1, le=100),
    principal: Principal = Depends(require_permissions(Permission.SCAN_READ)),
) -> list[ScanRecord]:
    try:
        rows = await list_scans(requested_by=principal.user_id, limit=limit)
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Assessment persistence is not configured") from None
    return [ScanRecord.model_validate(row) for row in rows]


@router.get("/{scan_id}", response_model=ScanRecord)
async def get_assessment(
    scan_id: UUID,
    principal: Principal = Depends(require_permissions(Permission.SCAN_READ)),
) -> ScanRecord:
    try:
        row = await get_scan(scan_id=scan_id, requested_by=principal.user_id)
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Assessment persistence is not configured") from None
    if row is None:
        raise HTTPException(status_code=404, detail="Assessment not found")
    return ScanRecord.model_validate(row)


@router.post("/{scan_id}/cancel", response_model=ScanRecord)
async def cancel_assessment(
    scan_id: UUID,
    principal: Principal = Depends(require_permissions(Permission.SCAN_CANCEL)),
) -> ScanRecord:
    try:
        row = await cancel_queued_scan(scan_id=scan_id, requested_by=principal.user_id)
        if row is None:
            existing = await get_scan(scan_id=scan_id, requested_by=principal.user_id)
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Assessment persistence is not configured") from None
    if row is None:
        if existing is None:
            raise HTTPException(status_code=404, detail="Assessment not found")
        raise HTTPException(status_code=409, detail="Only queued assessments can be cancelled")
    return ScanRecord.model_validate(row)
