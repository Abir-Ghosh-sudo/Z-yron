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
    """Analyze supplied source files and persist bounded potential findings to an owned scan.

    The source is never imported, executed, or sent over the network. Scope ownership,
    project binding and authorization are revalidated from the immutable snapshot.
    """
    try:
        scan = await get_scan(scan_id=scan_id, requested_by=principal.user_id)
        if scan is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        snapshot = await get_scope_snapshot(
            scan["scope_snapshot_id"], owner_id=principal.user_id
        )
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Scan or scope persistence is unavailable") from None

    if snapshot is None:
        raise HTTPException(status_code=404, detail="Authorized scope not found")
    if snapshot.owner_id != principal.user_id:
        raise HTTPException(status_code=404, detail="Authorized scope not found")
    if snapshot.project_id is None:
        raise HTTPException(status_code=403, detail="Scan scope is not bound to a verified project")
    if snapshot.authorization.valid_until <= datetime.now(UTC):
        raise HTTPException(status_code=403, detail="Scope authorization has expired")

    findings = analyze_source_files(payload.files)
    source_target = f"source://{snapshot.project_id}"
    persisted = 0
    evidence_persisted = 0
    selected = findings[:MAX_PERSISTED_FINDINGS]

    for finding in selected:
        technique = TECHNIQUE_BY_ID.get(finding.technique_id)
        if technique is None:
            continue
        file_path = finding.evidence.file
        confidence = min(float(finding.confidence), 0.69)
        details = {
            "source_file": file_path,
            "line": finding.evidence.line,
            "rule_id": finding.rule_id,
            "technique_id": finding.technique_id,
            "analysis": "static-source-indicator",
        }
        check_id = f"{finding.rule_id}:{finding.evidence.line}"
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
            target=file_path,
            evidence=details | {
                "evidence_hash": normalized.evidence_hash,
                "check_id": check_id,
            },
            remediation=finding.remediation,
        ))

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
        "note": (
            "Findings are unverified static indicators. Source excerpts and file contents "
            "are not persisted; no project code was executed."
        ),
    }
