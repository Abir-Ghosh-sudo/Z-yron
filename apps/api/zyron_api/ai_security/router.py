"""Owner- and immutable-scope-bound AI security assessment endpoints."""
from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from zyron_api.ai_security.engine import run_assessment_pipeline, run_regression, Hypothesis
from zyron_api.auth.dependencies import Principal, require_permissions
from zyron_api.auth.rbac import Permission
from zyron_api.persistence.audit import record_audit_event
from zyron_api.persistence.postgres import (
    DatabaseNotConfigured, get_scope_snapshot,
)
from zyron_api.persistence.projects import get_project
from zyron_api.security_testing.models import SourceFile

router = APIRouter(prefix="/api/v1/projects", tags=["ai-security-intelligence"])


class AIAssessmentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scope_snapshot_id: str = Field(min_length=10, max_length=80, pattern=r"^scope_[a-f0-9]{24}$")
    files: list[SourceFile] = Field(min_length=1, max_length=200)


class RegressionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scope_snapshot_id: str = Field(min_length=10, max_length=80, pattern=r"^scope_[a-f0-9]{24}$")
    fingerprint: str = Field(min_length=16, max_length=64, pattern=r"^[a-f0-9]+$")
    category: str = Field(min_length=2, max_length=80)
    title: str = Field(min_length=2, max_length=240)
    severity: str = Field(pattern=r"^(info|low|medium|high|critical)$")
    confidence: float = Field(ge=0, le=1)
    signal_ids: list[str] = Field(min_length=1, max_length=100)
    rationale: str = Field(min_length=1, max_length=1000)
    before: list[SourceFile] = Field(min_length=1, max_length=200)
    after: list[SourceFile] = Field(min_length=1, max_length=200)


async def _authorized_project(project_id: UUID, principal: Principal, scope_id: str):
    try:
        project = await get_project(project_id=project_id, owner_id=principal.user_id)
        snapshot = await get_scope_snapshot(scope_id, owner_id=principal.user_id)
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Project and scope persistence is unavailable") from None
    if project is None or snapshot is None:
        raise HTTPException(status_code=404, detail="Authorized project or scope snapshot not found")
    if project["authorization_status"] != "attested":
        raise HTTPException(status_code=403, detail="Project authorization must be attested")
    project_expiry = project.get("authorization_valid_until")
    if project_expiry is None or project_expiry <= datetime.now(UTC):
        raise HTTPException(status_code=403, detail="Project authorization is missing or expired")
    if snapshot.authorization.valid_until <= datetime.now(UTC):
        raise HTTPException(status_code=403, detail="Scope authorization has expired")
    if snapshot.authorization.authorization_ref != project.get("authorization_ref"):
        raise HTTPException(status_code=403, detail="Scope authorization does not match this project")
    return project, snapshot


@router.post("/{project_id}/ai-assessment")
async def run_ai_assessment(
    project_id: UUID,
    payload: AIAssessmentRequest,
    principal: Principal = Depends(require_permissions(Permission.SCAN_CREATE)),
) -> dict[str, object]:
    """Run all seven evidence-first stages on supplied source from an authorized project."""
    _project, snapshot = await _authorized_project(project_id, principal, payload.scope_snapshot_id)
    try:
        result = await run_assessment_pipeline(
            project_id=str(project_id),
            scope_snapshot_id=snapshot.snapshot_id,
            authorized_targets=[item.origin for item in snapshot.targets],
            files=payload.files,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    await record_audit_event(
        actor_id=principal.user_id,
        action="project.ai_security_assessment",
        resource_type="project",
        resource_id=str(project_id),
        outcome="completed",
        details={
            "scope_snapshot_id": snapshot.snapshot_id,
            "files_analyzed": len(payload.files),
            "hypotheses": len(result["hypotheses"]),
            "execution": result["execution"],
        },
    )
    return result


@router.post("/{project_id}/ai-assessment/regression")
async def run_ai_regression(
    project_id: UUID,
    payload: RegressionRequest,
    principal: Principal = Depends(require_permissions(Permission.SCAN_CREATE)),
) -> dict[str, object]:
    """Compare explicitly supplied pre- and post-fix source bundles."""
    _project, snapshot = await _authorized_project(project_id, principal, payload.scope_snapshot_id)
    hypothesis = Hypothesis(
        fingerprint=payload.fingerprint,
        category=payload.category,
        title=payload.title,
        severity=payload.severity,
        confidence=payload.confidence,
        signal_ids=tuple(payload.signal_ids),
        rationale=payload.rationale,
    )
    try:
        result = await run_regression(
            before=payload.before, after=payload.after, hypothesis=hypothesis,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    await record_audit_event(
        actor_id=principal.user_id,
        action="project.ai_regression_check",
        resource_type="project",
        resource_id=str(project_id),
        outcome="completed",
        details={"scope_snapshot_id": snapshot.snapshot_id, "fingerprint": payload.fingerprint,
                 "status": result.status},
    )
    return {
        "project_id": str(project_id),
        "scope_snapshot_id": snapshot.snapshot_id,
        "result": {
            "fingerprint": result.fingerprint,
            "status": result.status,
            "before_present": result.before_present,
            "after_present": result.after_present,
            "tests_passed": result.tests_passed,
            "details": list(result.details),
        },
    }
