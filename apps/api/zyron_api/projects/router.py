"""Developer-owned project registration and authorization attestation API."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit
from uuid import UUID
import httpx\nfrom fastapi import APIRouter, Depends, HTTPException, Query, status
from zyron_api.auth.dependencies import Principal, require_permissions
from zyron_api.auth.rbac import Permission
from zyron_api.persistence.audit import record_audit_event
from zyron_api.persistence.postgres import DatabaseNotConfigured
from zyron_api.persistence.projects import (\n    attest_project_authorization,\n    complete_ownership_verification,\n    create_ownership_challenge,\n    create_project,\n    get_pending_ownership_challenge,\n    get_project,\n    list_projects,\n)
from zyron_api.projects.models import (\n    AuthorizationAttestation,\n    OwnershipChallengeRequest,\n    OwnershipChallengeResponse,\n    OwnershipVerificationResponse,\n    ProjectAuthorizationResponse,\n    ProjectCreate,\n    ProjectRecord,\n)\nfrom zyron_api.projects.ownership import (\n    OwnershipVerificationError,\n    generate_challenge_token,\n    normalize_domain,\n    token_digest,\n    verify_dns_txt,\n    verify_github_file,\n)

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


@router.post("/{project_id}/ownership/challenge", response_model=OwnershipChallengeResponse)
async def create_project_ownership_challenge(
    project_id: UUID,
    payload: OwnershipChallengeRequest,
    principal: Principal = Depends(require_permissions(Permission.PROJECT_WRITE)),
) -> OwnershipChallengeResponse:
    """Create a short-lived proof-of-control challenge for a caller-owned project."""
    try:
        project = await get_project(project_id=project_id, owner_id=principal.user_id)
        if project is None:
            raise HTTPException(status_code=404, detail="Project not found")
        if payload.method == "github_file":
            resource = project.get("repository_url")
            if project.get("kind") != "github" or not resource:
                raise HTTPException(status_code=422, detail="A GitHub repository project is required")
            instruction = (
                "Add the exact line zyron-ownership=<token> to "
                ".well-known/zyron-ownership.txt on the repository default branch."
            )
        else:
            domain = normalize_domain(payload.domain or "")
            target_domains = {
                (urlsplit(item["origin"]).hostname or "").encode("idna").decode("ascii").lower()
                for item in project.get("targets", [])
                if isinstance(item, dict) and isinstance(item.get("origin"), str)
            }
            if domain not in target_domains:
                raise HTTPException(status_code=422, detail="Domain must exactly match a registered project target")
            resource = domain
            instruction = (
                f"Publish a TXT record at _zyron-verification.{domain} with value "
                "zyron-ownership=<token>."
            )
        token = generate_challenge_token()
        expires_at = datetime.now(UTC) + timedelta(minutes=30)
        row = await create_ownership_challenge(
            project_id=project_id,
            owner_id=principal.user_id,
            method=payload.method,
            resource=resource,
            token_sha256=token_digest(token),
            expires_at=expires_at,
        )
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Project persistence is not configured") from None
    except LookupError:
        raise HTTPException(status_code=404, detail="Project not found") from None
    except OwnershipVerificationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    return OwnershipChallengeResponse(
        challenge_id=row["challenge_id"],
        method=payload.method,
        resource=resource,
        token=token,
        expires_at=row["expires_at"],
        instruction=instruction,
    )


@router.post("/{project_id}/ownership/verify", response_model=OwnershipVerificationResponse)
async def verify_project_ownership(
    project_id: UUID,
    payload: OwnershipChallengeRequest,
    principal: Principal = Depends(require_permissions(Permission.PROJECT_WRITE)),
) -> OwnershipVerificationResponse:
    """Verify the published proof and atomically consume its challenge."""
    try:
        project = await get_project(project_id=project_id, owner_id=principal.user_id)
        if project is None:
            raise HTTPException(status_code=404, detail="Project not found")
        if payload.method == "github_file":
            resource = project.get("repository_url")
            if project.get("kind") != "github" or not resource:
                raise HTTPException(status_code=422, detail="A GitHub repository project is required")
        else:
            domain = normalize_domain(payload.domain or "")
            target_domains = {
                (urlsplit(item["origin"]).hostname or "").encode("idna").decode("ascii").lower()
                for item in project.get("targets", [])
                if isinstance(item, dict) and isinstance(item.get("origin"), str)
            }
            if domain not in target_domains:
                raise HTTPException(status_code=422, detail="Domain must exactly match a registered project target")
            resource = domain
        challenge = await get_pending_ownership_challenge(
            project_id=project_id,
            owner_id=principal.user_id,
            method=payload.method,
            resource=resource,
        )
        if challenge is None:
            raise HTTPException(status_code=409, detail="No active ownership challenge exists")
        try:
            proof_valid = (
                await verify_github_file(resource, challenge["token_sha256"])
                if payload.method == "github_file"
                else await verify_dns_txt(resource, challenge["token_sha256"])
            )
        except httpx.HTTPError:
            raise HTTPException(status_code=503, detail="Ownership verification provider is unavailable") from None
        if not proof_valid:
            await record_audit_event(
                actor_id=principal.user_id,
                action="project.ownership.verify",
                resource_type="project",
                resource_id=str(project_id),
                outcome="denied",
                details={"method": payload.method, "reason": "proof_not_found"},
            )
            raise HTTPException(status_code=422, detail="Ownership proof was not found or did not match")
        completed = await complete_ownership_verification(
            challenge_id=challenge["challenge_id"],
            project_id=project_id,
            owner_id=principal.user_id,
        )
        if not completed:
            raise HTTPException(status_code=409, detail="Ownership challenge expired or was already consumed")
        await record_audit_event(
            actor_id=principal.user_id,
            action="project.ownership.verify",
            resource_type="project",
            resource_id=str(project_id),
            outcome="completed",
            details={"method": payload.method, "resource": resource},
        )
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Project persistence is not configured") from None
    except OwnershipVerificationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    return OwnershipVerificationResponse(
        project_id=project_id,
        ownership_status="verified",
        verified_at=datetime.now(UTC),
    )
