"""Owner-isolated scan evidence read API."""
from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict

from zyron_api.auth.dependencies import Principal, require_permissions
from zyron_api.auth.rbac import Permission
from zyron_api.persistence.evidence import list_scan_evidence
from zyron_api.persistence.postgres import DatabaseNotConfigured

router = APIRouter(prefix="/api/v1/scans", tags=["scan-evidence"])


class EvidenceRecord(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    evidence_id: UUID
    scan_id: UUID
    target_origin: str
    check_id: str
    outcome: str
    details: dict[str, Any]
    created_at: datetime


@router.get("/{scan_id}/evidence", response_model=list[EvidenceRecord])
async def read_scan_evidence(
    scan_id: UUID,
    limit: int = Query(default=100, ge=1, le=500),
    principal: Principal = Depends(require_permissions(Permission.SCAN_READ)),
) -> list[EvidenceRecord]:
    try:
        rows = await list_scan_evidence(
            scan_id=scan_id, requested_by=principal.user_id, limit=limit
        )
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Evidence persistence is not configured") from None
    return [EvidenceRecord.model_validate(row) for row in rows]
