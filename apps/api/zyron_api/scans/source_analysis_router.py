"""Scan-scoped, owner-isolated SAST ingestion into normalized findings."""
from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException

from zyron_api.auth.dependencies import Principal, require_permissions
from zyron_api.auth.rbac import Permission
from zyron_api.persistence.audit import record_audit_event
from zyron_api.persistence.findings import record_pipeline_finding
from zyron_api.persistence.normalized_evidence import record_normalized_evidence
from zyron_api.persistence.postgres import DatabaseNotConfigured, get_scope_snapshot
from zyron_api.persistence.projects import get_project
from zyron_api.persistence.scans import get_scan
from zyron_api.scans.evidence import normalize_evidence
from zyron_api.security_testing.catalog import TECHNIQUE_BY_ID
from zyron_api.security_testing.models import SourceAnalysisRequest
from zyron_api.security_testing.sast import analyze_source_files

router = APIRouter(prefix="/api/v1/scans", tags=["scan-source-analysis"])
MAX_PERSISTED_FINDINGS = 500


@router.post("/{scan_id}/source-analysis")
async def analyze_scan_source(
    scan_id: UUID,
    payload: SourceAnalysisRequest,
    principal: Principal = Depends(require_permissions(Permission.SCAN_CREATE)),
) -> dict[str, object]:
    """Persist bounded static indicators to an owned, currently authorized project scan."""
    try:
        scan = await get_scan(scan_id=scan_id, requested_by=principal.user_id)
        if scan is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        if scan["status"] in {"cancelled", "failed"}:
            raise HTTPException(status_code=409, detail="Cancelled or failed scans cannot receive source analysis")
        snapshot = await get_scope_snapshot(
            scan["scope_snapshot_id"], owner_id=principal.user_id
        )
        if snapshot is None or snapshot.owner_id != principal.user_id:
            raise HTTPException(status_code=404, detail="Authorized scope not found")
        if snapshot.project_id is None:
            raise HTTPException(status_code=403, detail="Scan scope is not bound to a project")
        if snapshot.authorization.valid_until <= datetime.now(UTC):
            raise HTTPException(status_code=403, detail="Scope authorization has expired")
        project = await get_project(
            project_id=snapshot.project_id, owner_id=principal.user_id
        )
        if project is None:
            raise HTTPException(status_code=404, detail="Project not found")
        expiry = project.get("authorization_valid_until")
        if project.get("authorization_status") != "attested" or expiry is None or expiry <= datetime.now(UTC):
            raise HTTPException(status_code=403, detail="Project authorization is missing or expired")
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Scan, scope or project persistence is unavailable") from None

    findings = analyze_source_files(payload.files)
    selected = findings[:MAX_PERSISTED_FINDINGS]
    persisted = 0
    evidence_persisted = 0
    source_target = f"source://{snapshot.project_id}"

    try:
        for finding in selected:
            technique = TECHNIQUE_BY_ID.get(finding.technique_id)
            if technique is None:
                continue
            confidence = min(float(finding.confidence), 0.69)
            check_id = f"{finding.rule_id}:{finding.evidence.file}:{finding.evidence.line}"
            details = {
                "source_file": finding.evidence.file,
                "line": finding.evidence.line,
                "rule_id": finding.rule_id,
                "technique_id": finding.technique_id,
                "analysis": "static-source-indicator",
            }
            normalized = normalize_evidence(
                scan_id=str(scan_id),
                target_origin=source_target,
                check_id=check_id,
                technique_id=finding.technique_id,
                outcome="observed",
                details=details,
                signal_strength=confidence,
                reproducibility=1.0,
                source_reliability=0.8,
                scope_valid=True,
                independently_verified=False,
            )
            evidence_persisted += int(await record_normalized_evidence(
                scan_id=scan_id,
                evidence=normalized,
                provenance="static-source-analysis",
            ))
            persisted += int(await record_pipeline_finding(
                scan_id=scan_id,
                agent_id=f"sast:{finding.rule_id}",
                category=technique.category,
                severity=finding.severity,
                confidence=normalized.confidence,
                status="potential",
                title=finding.title,
                target=f"{source_target}/{finding.evidence.file}",
                evidence=details | {
                    "evidence_hash": normalized.evidence_hash,
                    "check_id": check_id,
                    "validation": "static_indicator_not_runtime_verified",
                },
                remediation=finding.remediation,
            ))
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Finding persistence is unavailable") from None

    await record_audit_event(
        actor_id=principal.user_id,
        action="scan.source_analysis",
        resource_type="scan",
        resource_id=str(scan_id),
        outcome="completed",
        details={
            "project_id": str(snapshot.project_id),
            "files_analyzed": len(payload.files),
            "findings_detected": len(findings),
            "findings_persisted": persisted,
            "evidence_persisted": evidence_persisted,
            "truncated": len(findings) > MAX_PERSISTED_FINDINGS,
            "execution": "static-source-only",
        },
    )
    return {
        "scan_id": str(scan_id),
        "project_id": str(snapshot.project_id),
        "files_analyzed": len(payload.files),
        "findings_detected": len(findings),
        "findings_persisted": persisted,
        "evidence_persisted": evidence_persisted,
        "truncated": len(findings) > MAX_PERSISTED_FINDINGS,
        "status": "potential_only",
        "execution": "static-source-only",
        "note": "Only relative file path and rule metadata are persisted; source excerpts are not stored and project code is never executed.",
    }
