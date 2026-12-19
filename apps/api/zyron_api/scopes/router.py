"""Authenticated API for creating and retrieving immutable assessment scopes."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from zyron_api.auth.dependencies import Principal, require_permissions
from zyron_api.auth.rbac import Permission
from zyron_api.persistence.audit import record_audit_event
from zyron_api.persistence.postgres import (
    DatabaseNotConfigured,
    get_scope_snapshot,
    save_scope_snapshot,
)
from zyron_api.policy.scope import ScopeError, ScopeRequest, ScopeSnapshot, create_scope_snapshot

router = APIRouter(prefix="/api/v1/scopes", tags=["assessment-scopes"])


@router.post("", response_model=ScopeSnapshot, status_code=status.HTTP_201_CREATED)
async def create_assessment_scope(
    payload: ScopeRequest,
    principal: Principal = Depends(require_permissions(Permission.SCOPE_CREATE)),
) -> ScopeSnapshot:
    """Validate authorization, freeze the target boundary and persist it.

    This endpoint creates a scope record only. It does not resolve DNS, probe targets,
    launch agents, or start a scan.
    """
    try:
        snapshot = create_scope_snapshot(payload, owner_id=principal.user_id)
        await save_scope_snapshot(snapshot)
        await record_audit_event(
            actor_id=principal.user_id,
            action="scope.create",
            resource_type="scope_snapshot",
            resource_id=snapshot.snapshot_id,
            outcome="completed",
            details={
                "target_count": len(snapshot.targets),
                "categories": list(snapshot.allowed_test_categories),
                "destructive_testing": False,
            },
        )
    except ScopeError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from None
    except DatabaseNotConfigured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Scope persistence is not configured",
        ) from None
    return snapshot


@router.get("/{snapshot_id}", response_model=ScopeSnapshot)
async def read_assessment_scope(
    snapshot_id: str,
    principal: Principal = Depends(require_permissions(Permission.SCOPE_READ)),
) -> ScopeSnapshot:
    """Retrieve an immutable scope snapshot by its opaque identifier."""
    if len(snapshot_id) > 80 or not snapshot_id.startswith("scope_"):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scope snapshot not found")
    try:
        snapshot = await get_scope_snapshot(snapshot_id, owner_id=principal.user_id)
    except DatabaseNotConfigured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Scope persistence is not configured",
        ) from None
    if snapshot is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scope snapshot not found")
    return snapshot
