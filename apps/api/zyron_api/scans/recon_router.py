"""Authenticated, owner-scoped reconnaissance API."""
from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from zyron_api.auth.dependencies import Principal, require_permissions
from zyron_api.auth.rbac import Permission
from zyron_api.persistence.postgres import DatabaseNotConfigured, get_scope_snapshot
from zyron_api.persistence.asset_graph import list_asset_history
from zyron_api.policy.scope import ScopeError, enforce_scope
from zyron_api.scans.recon import run_recon

router = APIRouter(prefix="/api/v1/recon", tags=["reconnaissance"])


class ReconRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scope_snapshot_id: str = Field(min_length=10, max_length=80)
    target_origin: str = Field(min_length=8, max_length=2048)


@router.post("/run")
async def execute_reconnaissance(
    payload: ReconRequest,
    principal: Principal = Depends(require_permissions(Permission.SCAN_CREATE)),
) -> dict[str, object]:
    """Run bounded reconnaissance against one target in the caller's live immutable scope."""
    try:
        snapshot = await get_scope_snapshot(
            payload.scope_snapshot_id, owner_id=principal.user_id,
        )
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Scope persistence is unavailable") from None
    if snapshot is None or snapshot.owner_id != principal.user_id:
        raise HTTPException(status_code=404, detail="Owned authorized scope not found")
    if snapshot.authorization.valid_until <= datetime.now(UTC):
        raise HTTPException(status_code=403, detail="Scope authorization has expired")
    if "recon" not in snapshot.allowed_test_categories:
        raise HTTPException(status_code=403, detail="Reconnaissance is not authorized by this scope")
    try:
        enforce_scope(payload.target_origin, snapshot)
        return await run_recon(payload.target_origin, scope_snapshot=snapshot)
    except ScopeError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None
    except (OSError, ValueError, TimeoutError) as exc:
        raise HTTPException(status_code=502, detail=f"Reconnaissance probe failed: {type(exc).__name__}") from None



@router.get("/scopes/{scope_snapshot_id}/assets")
async def read_recon_asset_history(
    scope_snapshot_id: str,
    limit: int = 500,
    principal: Principal = Depends(require_permissions(Permission.SCAN_READ)),
) -> dict[str, object]:
    """Return historical assets only for the authenticated owner's immutable scope."""
    if not 1 <= limit <= 1000:
        raise HTTPException(status_code=422, detail="limit must be between 1 and 1000")
    try:
        snapshot = await get_scope_snapshot(scope_snapshot_id, owner_id=principal.user_id)
        if snapshot is None or snapshot.owner_id != principal.user_id:
            raise HTTPException(status_code=404, detail="Owned authorized scope not found")
        assets = await list_asset_history(
            scope_snapshot_id=scope_snapshot_id,
            owner_id=principal.user_id,
            limit=limit,
        )
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Asset graph persistence is unavailable") from None
    return {
        "scope_snapshot_id": scope_snapshot_id,
        "asset_count": len(assets),
        "assets": assets,
        "history": True,
    }
