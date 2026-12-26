"""Authenticated API for creating and retrieving immutable project-bound assessment scopes."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from zyron_api.auth.dependencies import Principal, require_permissions
from zyron_api.auth.rbac import Permission
from zyron_api.persistence.audit import record_audit_event
from zyron_api.persistence.postgres import DatabaseNotConfigured, get_scope_snapshot, save_scope_snapshot
from zyron_api.persistence.projects import get_project
from zyron_api.policy.scope import ScopeError, ScopeRequest, ScopeSnapshot, create_scope_snapshot

router = APIRouter(prefix="/api/v1/scopes", tags=["assessment-scopes"])


@router.post("", response_model=ScopeSnapshot, status_code=status.HTTP_201_CREATED)
async def create_assessment_scope(
    payload: ScopeRequest,
    principal: Principal = Depends(require_permissions(Permission.SCOPE_CREATE)),
) -> ScopeSnapshot:
    """Create a scope only for an owner-verified project and its attested target set."""
    if payload.project_id is None:
        raise HTTPException(status_code=422, detail="project_id is required")
    try:
        project = await get_project(project_id=payload.project_id, owner_id=principal.user_id)
        if project is None:
            raise HTTPException(status_code=404, detail="Project not found")
        if project.get("ownership_status") != "verified":
            raise HTTPException(status_code=403, detail="Project ownership must be verified before scope creation")
        if project.get("authorization_status") != "attested":
            raise HTTPException(status_code=403, detail="Project authorization must be attested before scope creation")
        declaration = payload.authorization
        if (
            project.get("authorization_ref") != declaration.authorization_ref
            or project.get("authorized_by") != declaration.authorized_by
            or project.get("authorization_valid_until") != declaration.valid_until
        ):
            raise HTTPException(status_code=403, detail="Scope authorization does not match the project's attestation")
        registered_targets = {
            item.get("origin"): bool(item.get("allow_subdomains", False))
            for item in project.get("targets", [])
            if isinstance(item, dict) and isinstance(item.get("origin"), str)
        }
        for target in payload.targets:
            if target.origin not in registered_targets or (
                target.allow_subdomains and not registered_targets[target.origin]
            ):
                raise HTTPException(
                    status_code=403,
                    detail="Scope targets and subdomain permissions must not exceed the verified project registration",
                )
        snapshot = create_scope_snapshot(payload, owner_id=principal.user_id)
        await save_scope_snapshot(snapshot)
        await record_audit_event(
            actor_id=principal.user_id,
            action="scope.create",
            resource_type="scope_snapshot",
            resource_id=snapshot.snapshot_id,
            outcome="completed",
            details={
                "project_id": str(payload.project_id),
                "target_count": len(snapshot.targets),
                "categories": list(snapshot.allowed_test_categories),
                "destructive_testing": False,
            },
        )
    except ScopeError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from None
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Scope persistence is not configured") from None
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail="Authorization record is inconsistent") from exc
    return snapshot


@router.get("/{snapshot_id}", response_model=ScopeSnapshot)
async def read_assessment_scope(
    snapshot_id: str,
    principal: Principal = Depends(require_permissions(Permission.SCOPE_READ)),
) -> ScopeSnapshot:
    """Retrieve an immutable scope only while its project and authorization remain valid."""
    if len(snapshot_id) > 80 or not snapshot_id.startswith("scope_"):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scope snapshot not found")
    try:
        snapshot = await get_scope_snapshot(snapshot_id, owner_id=principal.user_id)
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Scope persistence is not configured") from None
    if snapshot is None:
        raise HTTPException(status_code=404, detail="Scope snapshot not found")
    return snapshot
