"""Controlled staging evidence intake and independent validation orchestration."""
from __future__ import annotations

from dataclasses import asdict, replace
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, field_validator

from zyron_api.auth.dependencies import Principal, require_permissions
from zyron_api.auth.rbac import Permission
from zyron_api.orchestration.engine import OrchestrationEngine
from zyron_api.orchestration.models import AgentTask, TaskStatus, WorkflowPlan
from zyron_api.persistence.audit import record_audit_event
from zyron_api.persistence.advanced_validations import (
    list_advanced_validations,
    record_advanced_validation,
)
from zyron_api.persistence.findings import record_pipeline_finding
from zyron_api.persistence.postgres import DatabaseNotConfigured, get_scope_snapshot
from zyron_api.persistence.projects import get_project
from zyron_api.persistence.scans import get_scan
from zyron_api.scans.remediation import remediation_for, remediation_with_rag
from zyron_api.policy.scope import ScopeError, enforce_scope
from zyron_api.security_testing.advanced_validators import (
    ADAPTERS,
    AuthorizedContext,
    Observation,
    ValidationInputError,
    independently_verify,
    TECHNIQUES as ADAPTER_TECHNIQUE_IDS,
)
from zyron_api.security_testing.catalog import TECHNIQUE_BY_ID

router = APIRouter(prefix="/api/v1/scans", tags=["advanced-assessment"])


def _new_workflow_id(scan_id: UUID, technique_id: int) -> str:
    """Allocate an execution identity before any workflow task can run."""
    return f"{scan_id}:{technique_id}:{uuid4().hex}"


class ObservationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    adapter: str = Field(min_length=2, max_length=100)
    facts: dict[str, Any]
    provenance: str = Field(min_length=4, max_length=500)
    observed_at: int = Field(gt=0)

    @field_validator("facts")
    @classmethod
    def bounded_facts(cls, value: dict[str, Any]) -> dict[str, Any]:
        import json

        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
        if len(encoded.encode("utf-8")) > 64_000:
            raise ValueError("Observation facts exceed 64 KB")
        return value


class AdvancedObservationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    project_id: UUID
    target_origin: str = Field(min_length=8, max_length=2048)
    technique_id: int = Field(ge=1, le=41)
    primary: ObservationInput
    verification: ObservationInput | None = None


def _observation(
    item: ObservationInput, *, project_id: str, scope_id: str, target: str,
) -> Observation:
    return Observation(
        adapter=item.adapter,
        context=AuthorizedContext(
            project_id=project_id, scope_id=scope_id, target=target,
            authorized=True, staging=True,
        ),
        facts=item.facts,
        provenance=item.provenance,
        observed_at=item.observed_at,
    )


@router.post("/{scan_id}/advanced-observations")
async def submit_advanced_observation(
    scan_id: UUID,
    payload: AdvancedObservationRequest,
    principal: Principal = Depends(require_permissions(Permission.SCAN_CREATE)),
) -> dict[str, object]:
    """Validate bounded collector observations for an owned, explicitly staged scope.

    This endpoint does not generate exploit traffic. Technique-specific collectors
    supply sanitized observations; optional verification must come from a distinct
    adapter and provenance source.
    """
    try:
        scan = await get_scan(scan_id=scan_id, requested_by=principal.user_id)
        project = await get_project(project_id=payload.project_id, owner_id=principal.user_id)
        if scan is None or project is None:
            raise HTTPException(status_code=404, detail="Scan or project not found")
        if project.get("authorization_status") != "attested":
            raise HTTPException(status_code=403, detail="Project authorization must be attested")
        expiry = project.get("authorization_valid_until")
        if expiry is None or expiry <= datetime.now(UTC):
            raise HTTPException(status_code=403, detail="Project authorization is missing or expired")
        scope_id = str(scan["scope_snapshot_id"])
        snapshot = await get_scope_snapshot(scope_id, owner_id=principal.user_id)
    except HTTPException:
        raise
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Assessment persistence is unavailable") from None

    if snapshot is None or snapshot.owner_id != principal.user_id:
        raise HTTPException(status_code=404, detail="Owned immutable scope not found")
    if snapshot.authorization.valid_until <= datetime.now(UTC):
        raise HTTPException(status_code=403, detail="Scope authorization has expired")
    if "staging" not in snapshot.allowed_test_categories:
        raise HTTPException(status_code=403, detail="Advanced active validation requires an explicitly authorized staging scope")

    try:
        enforce_scope(payload.target_origin, snapshot)
    except ScopeError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None

    technique = TECHNIQUE_BY_ID.get(payload.technique_id)
    adapter = next(
        (name for name, item in ADAPTERS.items() if ADAPTER_TECHNIQUE_IDS[item.technique] == payload.technique_id),
        None,
    )
    if technique is None or adapter is None:
        raise HTTPException(status_code=422, detail="No advanced evidence adapter is registered for this technique")
    if not ({"staging", "dast", "api", "passive"} & set(technique.modes)):
        raise HTTPException(status_code=422, detail="Technique does not support runtime evidence")

    primary = _observation(
        payload.primary, project_id=str(payload.project_id),
        scope_id=scope_id, target=payload.target_origin,
    )
    verification = (
        _observation(
            payload.verification, project_id=str(payload.project_id),
            scope_id=scope_id, target=payload.target_origin,
        )
        if payload.verification else None
    )
    try:
        primary.validate()
        if verification is not None:
            verification.validate()
            if verification.provenance == primary.provenance:
                raise ValidationInputError("Independent verification requires a distinct provenance source")
    except ValidationInputError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None

    primary_result = None
    verified_result = None

    async def primary_executor(_task: AgentTask, _results: dict[str, Any], _scope: str) -> dict[str, Any]:
        nonlocal primary_result
        primary_result = ADAPTERS[adapter].evaluate(primary)
        return asdict(primary_result)

    async def verifier_executor(_task: AgentTask, _results: dict[str, Any], _scope: str) -> dict[str, Any]:
        nonlocal verified_result
        if verification is None:
            return {"status": "not_provided", "confirmed": False}
        if primary_result is None:
            raise RuntimeError("PRIMARY_VALIDATION_RESULT_MISSING")
        verified_result = independently_verify(primary_result, verification)
        return {
            "status": "second_observation_reproduced_untrusted",
            "confirmed": False,
            "evidence_fingerprint": verified_result.evidence_fingerprint,
        }

    async def remediation_executor(_task: AgentTask, results: dict[str, Any], _scope: str) -> dict[str, Any]:
        base = remediation_for(payload.technique_id)
        if base is None:
            return {"available": False}
        guidance = await remediation_with_rag(
            owner_id=principal.user_id, technique_id=payload.technique_id,
        )
        return guidance or {
            "title": base.title,
            "recommendation": base.recommendation,
            "verification": base.verification,
            "knowledge_references": [],
            "rag_mode": "deterministic_fallback",
        }

    tasks = (
        AgentTask(
            task_id="collector-validation", agent_id=f"adapter:{adapter}",
            objective=f"Validate sanitized staging observations for technique {payload.technique_id}.",
            required_capabilities=(adapter,), timeout_seconds=30, max_attempts=1,
        ),
        AgentTask(
            task_id="independent-verification", agent_id="agent:independent-verifier",
            objective="Independently compare a separately sourced observation against the primary invariant.",
            depends_on=("collector-validation",), required_capabilities=("independent_verification",),
            timeout_seconds=30, max_attempts=1,
        ),
        AgentTask(
            task_id="rag-remediation", agent_id="agent:rag-remediation",
            objective="Generate deterministic remediation and enrich with owner-scoped knowledge citations.",
            depends_on=("independent-verification",), required_capabilities=("rag_remediation",),
            timeout_seconds=60, max_attempts=1,
        ),
    )
    engine = OrchestrationEngine({
        f"adapter:{adapter}": primary_executor,
        "agent:independent-verifier": verifier_executor,
        "agent:rag-remediation": remediation_executor,
    })
    workflow = await engine.run(WorkflowPlan(
        workflow_id=_new_workflow_id(scan_id, payload.technique_id),
        owner_id=principal.user_id, scope_snapshot_id=scope_id,
        tasks=tasks, max_concurrency=1, allow_partial_results=False,
    ))
    if any(result.status != TaskStatus.SUCCEEDED for result in workflow.results.values()):
        raise HTTPException(status_code=502, detail="Advanced validation workflow failed")

    remediation = workflow.results["rag-remediation"].output
    if primary_result is None:
        raise HTTPException(status_code=502, detail="Primary adapter produced no evidence")
    # Client-supplied adapter labels are not authenticated collector identities.
    # Preserve the second observation as lineage, but never auto-confirm it here.
    final_result = (
        replace(verified_result, status="potential", confidence=min(verified_result.confidence, 0.69))
        if verified_result else replace(primary_result, confidence=min(primary_result.confidence, 0.69))
    )
    status = "potential"

    evidence = {
        "primary": asdict(primary_result),
        "verification": (
            {
                **asdict(verified_result),
                "status": "potential",
                "confidence": min(verified_result.confidence, 0.69),
            }
            if verified_result else None
        ),
        "workflow_events": workflow.events,
        "remediation": remediation,
    }
    persisted = await record_advanced_validation(
        scan_id=scan_id, owner_id=principal.user_id, scope_snapshot_id=scope_id,
        target_origin=payload.target_origin, technique_id=payload.technique_id,
        technique=technique.name, primary_adapter=primary.adapter,
        verifier_adapter=verification.adapter if verification else None,
        outcome=final_result.outcome, confidence=final_result.confidence,
        validation_status=status, primary_fingerprint=primary_result.evidence_fingerprint,
        verification_fingerprint=verified_result.evidence_fingerprint if verified_result else None,
        combined_fingerprint=final_result.evidence_fingerprint,
        evidence=evidence,
        provenance=primary.provenance + (
            " | " + verification.provenance if verification else ""
        ),
    )

    await record_audit_event(
        actor_id=principal.user_id,
        action="scan.advanced_observation_ingest",
        resource_type="scan",
        resource_id=str(scan_id),
        outcome="completed",
        details={
            "scope_snapshot_id": scope_id,
            "technique_id": payload.technique_id,
            "validation_status": status,
            "verification_observation_supplied": verification is not None,
            "persisted": persisted,
            "evidence_fingerprint": final_result.evidence_fingerprint,
        },
    )

    if final_result.outcome not in {"no_issue_observed", "inconclusive"}:
        finding_status = "potential"
        confidence = min(final_result.confidence, 0.69)
        await record_pipeline_finding(
            scan_id=scan_id, agent_id=f"advanced:{adapter}",
            category=technique.category, severity="medium" if status == "confirmed" else "low",
            confidence=confidence, status=finding_status,
            title=f"{technique.name}: {final_result.outcome}",
            target=payload.target_origin,
            evidence={
                "technique_id": payload.technique_id,
                "validation_status": status,
                "evidence_fingerprint": final_result.evidence_fingerprint,
                "independent_verification": "verified" if status == "confirmed" else "not_verified",
            },
            remediation=str(remediation.get("recommendation", "Review the technique-specific remediation guidance.")),
        )

    return {
        "scan_id": str(scan_id),
        "scope_snapshot_id": scope_id,
        "technique_id": payload.technique_id,
        "technique": technique.name,
        "outcome": final_result.outcome,
        "confidence": final_result.confidence,
        "validation_status": status,
        "independent_verification": (
            "second_observation_received_but_collector_identity_untrusted"
            if verified_result else "not_provided"
        ),
        "persisted": persisted,
        "evidence_fingerprint": final_result.evidence_fingerprint,
        "remediation": remediation,
        "workflow": {
            "task_count": len(workflow.results),
            "completed_tasks": sum(item.status == TaskStatus.SUCCEEDED for item in workflow.results.values()),
        },
        "limitations": [
            "This API ingests sanitized observations from authorized collectors; it does not itself perform live exploit probes.",
            "A distinct adapter/provenance is required for the second-observation path, but the caller-supplied identity is not trusted.",
            "This API deliberately caps confidence and keeps findings potential; a separately authenticated verifier service is required before confirmation.",
        ],
    }


@router.get("/{scan_id}/advanced-observations")
async def read_advanced_observations(
    scan_id: UUID,
    limit: int = Query(default=100, ge=1, le=500),
    principal: Principal = Depends(require_permissions(Permission.SCAN_READ)),
) -> list[dict[str, Any]]:
    try:
        rows = await list_advanced_validations(
            scan_id=scan_id, owner_id=principal.user_id, limit=limit,
        )
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Advanced evidence persistence is unavailable") from None
    return rows
