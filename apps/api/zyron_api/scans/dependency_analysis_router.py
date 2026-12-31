"""Scan-scoped software composition analysis and OSV finding ingestion."""
from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException

from zyron_api.auth.dependencies import Principal, require_permissions
from zyron_api.auth.rbac import Permission
from zyron_api.persistence.audit import record_audit_event
from zyron_api.persistence.findings import record_pipeline_finding
from zyron_api.persistence.postgres import DatabaseNotConfigured, get_scope_snapshot
from zyron_api.persistence.projects import get_project
from zyron_api.persistence.scans import get_scan
from zyron_api.security_testing.router import DependencyAnalysisRequest, _resolved_version
from zyron_api.security_testing.sca import analyze_dependency_manifests
from zyron_api.vuln_intel.osv import query_osv_batch
from zyron_api.vuln_intel.versioning import package_is_affected

router = APIRouter(prefix="/api/v1/scans", tags=["scan-dependency-analysis"])
MAX_OSV_QUERIES = 100
MAX_PERSISTED_FINDINGS = 500


@router.post("/{scan_id}/dependency-analysis")
async def analyze_scan_dependencies(
    scan_id: UUID,
    payload: DependencyAnalysisRequest,
    principal: Principal = Depends(require_permissions(Permission.SCAN_CREATE)),
) -> dict[str, object]:
    """Inventory manifests and persist exact-version OSV matches to an owned scan."""
    try:
        scan = await get_scan(scan_id=scan_id, requested_by=principal.user_id)
        if scan is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        if scan["status"] in {"cancelled", "failed"}:
            raise HTTPException(status_code=409, detail="Cancelled or failed scans cannot receive dependency analysis")
        snapshot = await get_scope_snapshot(scan["scope_snapshot_id"], owner_id=principal.user_id)
        if snapshot is None or snapshot.owner_id != principal.user_id:
            raise HTTPException(status_code=404, detail="Authorized scope not found")
        if snapshot.project_id is None:
            raise HTTPException(status_code=403, detail="Scan scope is not bound to a project")
        if snapshot.authorization.valid_until <= datetime.now(UTC):
            raise HTTPException(status_code=403, detail="Scope authorization has expired")
        project = await get_project(project_id=snapshot.project_id, owner_id=principal.user_id)
        if project is None:
            raise HTTPException(status_code=404, detail="Project not found")
        expiry = project.get("authorization_valid_until")
        if project.get("authorization_status") != "attested" or expiry is None or expiry <= datetime.now(UTC):
            raise HTTPException(status_code=403, detail="Project authorization is missing or expired")
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Scan, scope or project persistence is unavailable") from None

    try:
        inventory = analyze_dependency_manifests(payload.files)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None

    resolved = []
    if payload.query_osv:
        for dependency in inventory["dependencies"]:
            version = _resolved_version(str(dependency["version_spec"]))
            if version is not None:
                resolved.append((dependency, version))
        if len(resolved) > MAX_OSV_QUERIES:
            raise HTTPException(status_code=422, detail="OSV enrichment is limited to 100 resolved dependencies per request")

    matched: list[dict[str, object]] = []
    query_count = 0
    if resolved:
        try:
            query_count = len(resolved)
            batches = await query_osv_batch([
                {"ecosystem": str(item["ecosystem"]), "name": str(item["name"]), "version": version}
                for item, version in resolved
            ])
            for (dependency, version), records in zip(resolved, batches, strict=True):
                for record in records:
                    affected = any(
                        package_is_affected(
                            ecosystem=str(dependency["ecosystem"]),
                            package_name=str(dependency["name"]),
                            installed_version=version,
                            affected_packages=[item],
                        )
                        for item in record.affected
                    )
                    if affected:
                        matched.append({
                            "ecosystem": dependency["ecosystem"],
                            "package": dependency["name"],
                            "installed_version": version,
                            "manifest": dependency["manifest"],
                            "advisory_id": record.advisory_id,
                            "title": record.title,
                            "severity": record.severity,
                            "cwes": record.cwes,
                            "references": record.references[:10],
                            "version_match": True,
                            "source": "OSV",
                        })
        except Exception:
            raise HTTPException(status_code=503, detail="OSV advisory enrichment is unavailable") from None

    persisted = 0
    try:
        for item in matched[:MAX_PERSISTED_FINDINGS]:
            severity = str(item["severity"]).lower()
            if severity not in {"info", "low", "medium", "high", "critical"}:
                severity = "info"
            evidence = {
                "advisory_id": item["advisory_id"],
                "ecosystem": item["ecosystem"],
                "package": item["package"],
                "installed_version": item["installed_version"],
                "manifest": item["manifest"],
                "version_match": True,
                "source": "OSV",
                "references": item["references"],
                "cwes": item["cwes"],
                "validation": "exact_package_identity_and_affected_version_range",
            }
            persisted += int(await record_pipeline_finding(
                scan_id=scan_id,
                agent_id=f"sca:osv:{item['advisory_id']}",
                category="Software Composition",
                severity=severity,
                confidence=0.95,
                status="potential",
                title=f"{item['package']} {item['installed_version']} affected by {item['advisory_id']}",
                target=f"package://{item['ecosystem']}/{item['package']}@{item['installed_version']}",
                evidence=evidence,
                remediation=f"Upgrade {item['package']} to a release outside the affected OSV range; verify the fixed version in the advisory.",
            ))
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Finding persistence is unavailable") from None

    await record_audit_event(
        actor_id=principal.user_id,
        action="scan.dependency_analysis",
        resource_type="scan",
        resource_id=str(scan_id),
        outcome="completed",
        details={
            "project_id": str(snapshot.project_id),
            "manifests_analyzed": len(inventory["manifests_analyzed"]),
            "dependency_count": inventory["dependency_count"],
            "osv_queries": query_count,
            "matched_advisories": len(matched),
            "findings_persisted": persisted,
            "execution": "manifest-inventory-with-exact-osv-version-matching",
        },
    )
    return {
        "scan_id": str(scan_id),
        "project_id": str(snapshot.project_id),
        **inventory,
        "osv_queries": query_count,
        "matched_advisories": matched,
        "findings_persisted": persisted,
        "truncated": len(matched) > MAX_PERSISTED_FINDINGS,
        "advisory_status": ("matched" if matched else "no_matches") if payload.query_osv else "not_requested",
        "execution": "offline-manifest-inventory-with-optional-osv-enrichment",
        "note": "Only exact resolved package versions with matching OSV ecosystem, package identity and affected ranges are persisted as potential findings. No project code is executed.",
    }
