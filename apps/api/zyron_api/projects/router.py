"""Developer-owned project registration and authorization attestation API."""
from __future__ import annotations
from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException, Query, status
from zyron_api.auth.dependencies import Principal, require_permissions
from zyron_api.auth.rbac import Permission
from zyron_api.persistence.audit import record_audit_event
from zyron_api.persistence.postgres import DatabaseNotConfigured
from zyron_api.persistence.projects import attest_project_authorization, create_project, get_project, list_projects
from zyron_api.projects.models import AuthorizationAttestation, ProjectAuthorizationResponse, ProjectCreate, ProjectRecord

router = APIRouter(prefix="/api/v1/projects", tags=["developer-projects"])

def _record(row: dict[str, object]) -> ProjectRecord:
    return ProjectRecord.model_validate(row)

@router.post("", response_model=ProjectRecord, status_code=status.HTTP_201_CREATED)
async def register_project(payload: ProjectCreate,
    principal: Principal = Depends(require_permissions(Permission.PROJECT_WRITE))) -> ProjectRecord:
    """Register project metadata only; no repository, DNS, or target access is performed."""
    if payload.kind.value == "github" and payload.repository_url is None:
        raise HTTPException(status_code=422, detail="GitHub projects require repository_url")
    if payload.kind.value in {"web", "api"} and not payload.targets:
        raise HTTPException(status_code=422, detail="Web/API projects require at least one target origin")
    try:
        row = await create_project(owner_id=principal.user_id, name=payload.name, kind=payload.kind.value,
            description=payload.description, repository_url=str(payload.repository_url) if payload.repository_url else None,
            targets=[target.model_dump(mode="json") for target in payload.targets])
        await record_audit_event(actor_id=principal.user_id, action="project.register", resource_type="project",
            resource_id=str(row["project_id"]), outcome="completed",
            details={"kind": payload.kind.value, "target_count": len(payload.targets)})
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Project persistence is not configured") from None
    return _record(row)

@router.get("", response_model=list[ProjectRecord])
async def read_projects(limit: int = Query(default=50, ge=1, le=100),
    principal: Principal = Depends(require_permissions(Permission.PROJECT_READ))) -> list[ProjectRecord]:
    try:
        rows = await list_projects(owner_id=principal.user_id, limit=limit)
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Project persistence is not configured") from None
    return [_record(row) for row in rows]

@router.get("/{project_id}", response_model=ProjectRecord)
async def read_project(project_id: UUID,
    principal: Principal = Depends(require_permissions(Permission.PROJECT_READ))) -> ProjectRecord:
    try:
        row = await get_project(project_id=project_id, owner_id=principal.user_id)
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Project persistence is not configured") from None
    if row is None:
        raise HTTPException(status_code=404, detail="Project not found")
    return _record(row)

@router.post("/{project_id}/authorization/attest", response_model=ProjectAuthorizationResponse)
async def attest_project(project_id: UUID, payload: AuthorizationAttestation,
    principal: Principal = Depends(require_permissions(Permission.PROJECT_WRITE))) -> ProjectAuthorizationResponse:
    """Record caller's explicit authorization declaration for a caller-owned project."""
    try:
        row = await attest_project_authorization(project_id=project_id, owner_id=principal.user_id,
            authorization_ref=payload.authorization_ref, authorized_by=payload.authorized_by,
            valid_until=payload.valid_until)
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Project persistence is not configured") from None
    if row is None:
        raise HTTPException(status_code=404, detail="Project not found")
    await record_audit_event(actor_id=principal.user_id, action="project.authorization.attest",
        resource_type="project", resource_id=str(project_id), outcome="completed",
        details={"authorization_ref": payload.authorization_ref, "valid_until": payload.valid_until.isoformat(),
                 "independent_ownership_verification": False})
    return ProjectAuthorizationResponse(project=_record(row))
