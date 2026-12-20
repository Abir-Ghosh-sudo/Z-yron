"""Authenticated assessment queue and lifecycle endpoints."""
from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict

from zyron_api.auth.dependencies import Principal, require_permissions
from zyron_api.auth.rbac import Permission
from zyron_api.persistence.audit import record_audit_event
from zyron_api.persistence.postgres import DatabaseNotConfigured
from zyron_api.persistence.scans import (
    cancel_queued_scan,
    create_scan,
    get_scan,
    list_scans,
)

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
    await record_audit_event(
        actor_id=principal.user_id,
        action="scan.enqueue",
        resource_type="scan",
        resource_id=str(row["scan_id"]),
        outcome="completed",
        details={"scope_snapshot_id": payload.scope_snapshot_id, "status": "queued"},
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
    await record_audit_event(
        actor_id=principal.user_id,
        action="scan.cancel",
        resource_type="scan",
        resource_id=str(scan_id),
        outcome="completed",
        details={"status": "cancelled"},
    )
    return ScanRecord.model_validate(row)
