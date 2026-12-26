"""Owner-isolated source analysis API; performs no remote target testing."""
from __future__ import annotations
from datetime import UTC, datetime
import re
from pydantic import BaseModel, ConfigDict, Field
from uuid import UUID
from fastapi import APIRouter, Depends, HTTPException
from zyron_api.auth.dependencies import Principal, require_permissions
from zyron_api.auth.rbac import Permission
from zyron_api.persistence.audit import record_audit_event
from zyron_api.persistence.postgres import DatabaseNotConfigured, get_scope_snapshot
from zyron_api.persistence.scans import get_scan
from zyron_api.persistence.findings import record_pipeline_finding
from zyron_api.security_testing.catalog import TECHNIQUE_BY_ID
from zyron_api.persistence.projects import get_project
from zyron_api.security_testing.catalog import catalogue_payload
from zyron_api.security_testing.coverage import security_coverage_payload
from zyron_api.security_testing.models import SourceAnalysisRequest, SourceAnalysisResponse
from zyron_api.security_testing.sast import analyze_source_files
from zyron_api.security_testing.sca import analyze_dependency_manifests
from zyron_api.vuln_intel.osv import query_osv_batch
from zyron_api.vuln_intel.versioning import package_is_affected
from zyron_api.security_testing.validators import (
    decode_jwt_unverified, review_graphql_document, review_openapi_document,
    validate_oauth_configuration,
)
from zyron_api.security_testing.identity_checks import review_session_cookie
from zyron_api.security_testing.network_checks import inspect_authorized_transport
from zyron_api.security_testing.polyglot_ast import parse_polyglot_ast
from zyron_api.security_testing.runtime_validators import (
    analyze_graphql_query_complexity, review_oidc_discovery,
    validate_oauth_callback, verify_jwt_with_jwks,
)

router = APIRouter(prefix="/api/v1", tags=["security-analysis"])


class DependencyAnalysisRequest(SourceAnalysisRequest):
    query_osv: bool = False
    scan_id: UUID | None = None




async def _authorized_scan_project(scan_id: UUID, principal: Principal) -> tuple[dict[str, object], object, dict[str, object]]:
    scan = await get_scan(scan_id=scan_id, requested_by=principal.user_id)
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan not found")
    if scan["status"] in {"cancelled", "failed"}:
        raise HTTPException(status_code=409, detail="Cancelled or failed scans cannot receive analysis results")
    snapshot = await get_scope_snapshot(scan["scope_snapshot_id"], owner_id=principal.user_id)
    if snapshot is None or snapshot.project_id is None or snapshot.authorization.valid_until <= datetime.now(UTC):
        raise HTTPException(status_code=403, detail="The scan scope is missing or authorization has expired")
    project = await get_project(project_id=snapshot.project_id, owner_id=principal.user_id)
    if project is None or project["authorization_status"] != "attested":
        raise HTTPException(status_code=403, detail="The scan project is not currently authorized")
    expiry = project.get("authorization_valid_until")
    if expiry is None or expiry <= datetime.now(UTC):
        raise HTTPException(status_code=403, detail="Project authorization is missing or expired")
    return scan, snapshot, project


def _source_finding_payload(item: object, project_id: str) -> dict[str, object]:
    technique = TECHNIQUE_BY_ID[item.technique_id]
    return {
        "agent_id": f"sast:{item.rule_id}",
        "category": technique.category,
        "severity": item.severity,
        "confidence": min(float(item.confidence), 0.69),
        "status": "potential",
        "title": item.title,
        "target": f"source://{project_id}/{item.evidence.file}",
        "evidence": {
            "technique_id": item.technique_id,
            "technique": item.technique,
            "rule_id": item.rule_id,
            "file": item.evidence.file,
            "line": item.evidence.line,
            "excerpt": item.evidence.excerpt,
            "validation": "static_indicator_not_runtime_verified",
        },
        "remediation": item.remediation,
    }


def _resolved_version(value: str) -> str | None:
    candidate = value.strip()
    if candidate.startswith(("==", "===")):
        candidate = candidate.lstrip("=").strip()
    if re.fullmatch(r"v?[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[-+][0-9A-Za-z.-]+)?", candidate):
        return candidate
    return None

@router.get("/security-techniques")
async def get_security_techniques(
    principal: Principal = Depends(require_permissions(Permission.PROJECT_READ)),
) -> dict[str, object]:
    return {"count": 41, "techniques": catalogue_payload(),
            "note": "Catalogue status describes source-rule availability, not full DAST/API coverage."}

@router.get("/security-techniques/coverage")
async def get_security_technique_coverage(
    principal: Principal = Depends(require_permissions(Permission.PROJECT_READ)),
) -> dict[str, object]:
    """Expose static-rule coverage without overstating dynamic technique support."""
    return security_coverage_payload()


@router.post("/projects/{project_id}/source-analysis", response_model=SourceAnalysisResponse)
async def analyze_project_source(
    project_id: UUID,
    payload: SourceAnalysisRequest,
    principal: Principal = Depends(require_permissions(Permission.SCAN_CREATE)),
) -> SourceAnalysisResponse:
    try:
        project = await get_project(project_id=project_id, owner_id=principal.user_id)
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Project persistence is not configured") from None
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found")
    if project["authorization_status"] != "attested":
        raise HTTPException(status_code=403, detail="Project authorization must be attested before analysis")
    expiry = project.get("authorization_valid_until")
    if expiry is None or expiry <= datetime.now(UTC):
        raise HTTPException(status_code=403, detail="Project authorization is missing or expired")
    findings = analyze_source_files(payload.files)
    await record_audit_event(actor_id=principal.user_id, action="project.source_analysis",
        resource_type="project", resource_id=str(project_id), outcome="completed",
        details={"files_analyzed": len(payload.files), "findings_count": len(findings),
                 "execution": "static-source-only"})
    return SourceAnalysisResponse(project_id=str(project_id), files_analyzed=len(payload.files),
        findings_count=len(findings), findings=findings)


@router.post("/projects/{project_id}/advanced-source-analysis")
async def analyze_project_source_advanced(
    project_id: UUID,
    payload: SourceAnalysisRequest,
    principal: Principal = Depends(require_permissions(Permission.SCAN_CREATE)),
) -> dict[str, object]:
    """Run bounded multi-language source indicators for an attested owned project."""
    from zyron_api.security_testing.advanced_engine import analyze_polyglot_source

    try:
        project = await get_project(project_id=project_id, owner_id=principal.user_id)
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Project persistence is not configured") from None
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found")
    if project["authorization_status"] != "attested":
        raise HTTPException(status_code=403, detail="Project authorization must be attested before analysis")
    expiry = project.get("authorization_valid_until")
    if expiry is None or expiry <= datetime.now(UTC):
        raise HTTPException(status_code=403, detail="Project authorization is missing or expired")
    findings = analyze_polyglot_source(payload.files)
    await record_audit_event(actor_id=principal.user_id, action="project.advanced_source_analysis",
        resource_type="project", resource_id=str(project_id), outcome="completed",
        details={"files_analyzed": len(payload.files), "findings_count": len(findings),
                 "execution": "static-multilanguage-source-only"})
    return {"project_id": str(project_id), "files_analyzed": len(payload.files),
            "findings_count": len(findings), "findings": findings,
            "execution": "static-multilanguage-source-only",
            "ast_parses": [parse_polyglot_ast(item.path, item.content) for item in payload.files
                           if item.path.lower().endswith((".js", ".jsx", ".mjs", ".ts", ".tsx", ".java", ".go"))],
            "note": "Findings are potential source indicators; optional Tree-sitter parser results are reported separately; no runtime exploit validation was performed."}


class OAuthCallbackFixture(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_state: str = Field(min_length=16, max_length=512)
    returned_state: str | None = Field(default=None, max_length=512)
    expected_issuer: str | None = Field(default=None, max_length=2048)
    returned_issuer: str | None = Field(default=None, max_length=2048)
    expected_nonce: str | None = Field(default=None, max_length=512)
    returned_nonce: str | None = Field(default=None, max_length=512)
    authorization_code: str | None = Field(default=None, max_length=4096)
    error: str | None = Field(default=None, max_length=256)


class SchemaReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    openapi_document: str | None = Field(default=None, max_length=2_000_000)
    graphql_document: str | None = Field(default=None, max_length=2_000_000)
    oauth_configuration: dict[str, object] | None = None
    session_cookie_header: str | None = Field(default=None, max_length=8192)
    jwt_sample_token: str | None = Field(default=None, max_length=16384)
    jwt_jwks_document: str | None = Field(default=None, max_length=512000)
    expected_jwt_issuer: str | None = Field(default=None, max_length=2048)
    expected_jwt_audience: str | None = Field(default=None, max_length=512)
    oidc_discovery_document: str | None = Field(default=None, max_length=512000)
    expected_oidc_issuer: str | None = Field(default=None, max_length=2048)
    graphql_query: str | None = Field(default=None, max_length=256000)
    oauth_callback: OAuthCallbackFixture | None = None


@router.post("/projects/{project_id}/security-validation/schema-review")
async def review_project_security_schemas(
    project_id: UUID,
    payload: SchemaReviewRequest,
    principal: Principal = Depends(require_permissions(Permission.SCAN_CREATE)),
) -> dict[str, object]:
    """Review supplied API/auth schemas offline; never contacts declared API servers."""
    if not any((payload.openapi_document, payload.graphql_document, payload.oauth_configuration,
                payload.session_cookie_header, payload.jwt_sample_token, payload.jwt_jwks_document,
                payload.oidc_discovery_document, payload.graphql_query, payload.oauth_callback)):
        raise HTTPException(status_code=422, detail="At least one schema or OAuth configuration is required")
    try:
        project = await get_project(project_id=project_id, owner_id=principal.user_id)
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Project persistence is not configured") from None
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found")
    if project["authorization_status"] != "attested":
        raise HTTPException(status_code=403, detail="Project authorization must be attested before analysis")
    expiry = project.get("authorization_valid_until")
    if expiry is None or expiry <= datetime.now(UTC):
        raise HTTPException(status_code=403, detail="Project authorization is missing or expired")

    results: dict[str, object] = {}
    try:
        if payload.openapi_document is not None:
            results["openapi"] = review_openapi_document(payload.openapi_document)
        if payload.graphql_document is not None:
            results["graphql"] = review_graphql_document(payload.graphql_document)
        if payload.oauth_configuration is not None:
            results["oauth"] = {
                "findings": validate_oauth_configuration(payload.oauth_configuration),
                "execution": "offline-configuration-review",
            }
        if payload.session_cookie_header is not None:
            results["session"] = {"findings": review_session_cookie(payload.session_cookie_header),
                                  "execution": "offline-cookie-attribute-review"}
        if payload.jwt_sample_token is not None:
            if payload.jwt_jwks_document is not None:
                if not payload.expected_jwt_issuer or not payload.expected_jwt_audience:
                    raise ValueError("Expected JWT issuer and audience are required with JWKS verification")
                results["jwt"] = verify_jwt_with_jwks(
                    payload.jwt_sample_token, payload.jwt_jwks_document,
                    issuer=payload.expected_jwt_issuer, audience=payload.expected_jwt_audience)
            else:
                results["jwt"] = decode_jwt_unverified(payload.jwt_sample_token)
        elif payload.jwt_jwks_document is not None:
            raise ValueError("A JWT sample token is required for JWKS verification")
        if payload.oidc_discovery_document is not None:
            if not payload.expected_oidc_issuer:
                raise ValueError("Expected OIDC issuer is required for discovery review")
            results["oidc_discovery"] = review_oidc_discovery(
                payload.oidc_discovery_document, expected_issuer=payload.expected_oidc_issuer)
        if payload.graphql_query is not None:
            results["graphql_query_complexity"] = analyze_graphql_query_complexity(payload.graphql_query)
        if payload.oauth_callback is not None:
            results["oauth_callback"] = validate_oauth_callback(**payload.oauth_callback.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None

    await record_audit_event(
        actor_id=principal.user_id,
        action="project.security_schema_review",
        resource_type="project",
        resource_id=str(project_id),
        outcome="completed",
        details={"reviewed": sorted(results), "network_requests": 0},
    )
    return {
        "project_id": str(project_id),
        "results": results,
        "execution": "offline-schema-and-configuration-review",
        "network_requests": 0,
        "limitations": [
            "Schema review does not prove runtime authorization or exploitability.",
            "IDOR and privilege-boundary validation requires two or more provisioned test identities and an explicit expected access policy.",
            "JWKS signature verification uses the caller-supplied trusted key set; token-controlled jku/x5u URLs are never fetched. ID-token nonce validation and live code exchange remain separate.",
            "OIDC discovery review consumes a supplied fixture and makes no discovery request.",
            "GraphQL query complexity is a conservative static shape estimate; fragments are marked inconclusive.",
            "Do not submit live production session cookies or bearer tokens; use synthetic test samples.",
        ],
    }


class TransportReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scope_snapshot_id: str = Field(min_length=8, max_length=100)
    origin: str = Field(min_length=8, max_length=2048)


@router.post("/projects/{project_id}/security-validation/transport")
async def review_project_transport(
    project_id: UUID,
    payload: TransportReviewRequest,
    principal: Principal = Depends(require_permissions(Permission.SCAN_CREATE)),
) -> dict[str, object]:
    """Inspect DNS/TLS for one HTTPS origin inside the project's current authorized scope."""
    try:
        project = await get_project(project_id=project_id, owner_id=principal.user_id)
        snapshot = await get_scope_snapshot(payload.scope_snapshot_id, owner_id=principal.user_id)
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Project or scope persistence is unavailable") from None
    if project is None or snapshot is None:
        raise HTTPException(status_code=404, detail="Project or authorized scope not found")
    if project["authorization_status"] != "attested":
        raise HTTPException(status_code=403, detail="Project authorization must be attested")
    expiry = project.get("authorization_valid_until")
    if expiry is None or expiry <= datetime.now(UTC):
        raise HTTPException(status_code=403, detail="Project authorization is missing or expired")
    if snapshot.owner_id != principal.user_id or snapshot.authorization.valid_until <= datetime.now(UTC):
        raise HTTPException(status_code=403, detail="Authorized scope is expired or not owned by requester")
    try:
        result = await inspect_authorized_transport(payload.origin, snapshot)
    except (ValueError, PermissionError, OSError, TimeoutError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)[:240]) from None
    await record_audit_event(
        actor_id=principal.user_id,
        action="project.security_transport_review",
        resource_type="project",
        resource_id=str(project_id),
        outcome="completed",
        details={"scope_snapshot_id": snapshot.snapshot_id, "target": payload.origin,
                 "check": "single-host-dns-tls", "http_requests": 0},
    )
    return {"project_id": str(project_id), "scope_snapshot_id": snapshot.snapshot_id,
            "result": result, "execution": "authorized-passive-dns-tls"}


@router.post("/projects/{project_id}/dependency-analysis")
async def analyze_project_dependencies(
    project_id: UUID,
    payload: DependencyAnalysisRequest,
    principal: Principal = Depends(require_permissions(Permission.SCAN_CREATE)),
) -> dict[str, object]:
    """Inventory dependencies and optionally match resolved versions against OSV."""
    try:
        project = await get_project(project_id=project_id, owner_id=principal.user_id)
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Project persistence is not configured") from None
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found")
    if project["authorization_status"] != "attested":
        raise HTTPException(status_code=403, detail="Project authorization must be attested before analysis")
    expiry = project.get("authorization_valid_until")
    if expiry is None or expiry <= datetime.now(UTC):
        raise HTTPException(status_code=403, detail="Project authorization is missing or expired")
    try:
        inventory = analyze_dependency_manifests(payload.files)
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    advisory_results: list[dict[str, object]] = []
    query_count = 0
    if payload.query_osv and payload.scan_id is None:
        raise HTTPException(status_code=422, detail="scan_id is required when OSV advisory enrichment is requested")
    if payload.scan_id is not None:
        try:
            _scan, snapshot, _project = await _authorized_scan_project(payload.scan_id, principal)
        except DatabaseNotConfigured:
            raise HTTPException(status_code=503, detail="Scan persistence is not configured") from None
        if snapshot.project_id != project_id:
            raise HTTPException(status_code=403, detail="Scan scope belongs to a different project")
    if payload.query_osv:
        resolved = []
        for dependency in inventory["dependencies"]:
            version = _resolved_version(str(dependency["version_spec"]))
            if version is not None:
                resolved.append((dependency, version))
        if len(resolved) > 100:
            raise HTTPException(status_code=422, detail="OSV enrichment is limited to 100 resolved dependencies per request")
        if resolved:
            try:
                query_count = len(resolved)
                batches = await query_osv_batch([
                    {"ecosystem": str(item["ecosystem"]), "name": str(item["name"]), "version": version}
                    for item, version in resolved
                ])
                for (dependency, version), records in zip(resolved, batches, strict=True):
                    for record in records:
                        matched = any(
                            package_is_affected(
                                ecosystem=str(dependency["ecosystem"]),
                                package_name=str(dependency["name"]),
                                installed_version=version,
                                affected_packages=[affected],
                            )
                            for affected in record.affected
                        )
                        if matched:
                            advisory_results.append({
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
    persisted_advisories = 0
    if payload.scan_id is not None:
        for advisory in advisory_results:
            severity = str(advisory.get("severity", "medium")).lower()
            if severity not in {"info", "low", "medium", "high", "critical"}:
                severity = "medium"
            target = f"package://{advisory['ecosystem']}/{advisory['package']}@{advisory['installed_version']}"
            persisted_advisories += await record_pipeline_finding(
                scan_id=payload.scan_id,
                agent_id="sca:osv",
                category="Software Composition",
                severity=severity,
                confidence=0.69,
                status="potential",
                title=f"{advisory['advisory_id']} affects {advisory['package']} {advisory['installed_version']}",
                target=target,
                evidence={
                    "source": "OSV",
                    "advisory_id": advisory["advisory_id"],
                    "package": advisory["package"],
                    "ecosystem": advisory["ecosystem"],
                    "installed_version": advisory["installed_version"],
                    "manifest": advisory["manifest"],
                    "version_match": True,
                    "references": advisory["references"],
                    "validation": "exact_version_and_ecosystem_match",
                },
                remediation="Review the advisory's affected range and upgrade to a vendor-supported version outside that range.",
            )
    await record_audit_event(
        actor_id=principal.user_id,
        action="project.dependency_inventory",
        resource_type="project",
        resource_id=str(project_id),
        outcome="completed",
        details={
            "manifests_analyzed": len(inventory["manifests_analyzed"]),
            "dependency_count": inventory["dependency_count"],
            "osv_queries": query_count,
            "matched_advisories": len(advisory_results),
            "findings_persisted": persisted_advisories,
            "scan_id": str(payload.scan_id) if payload.scan_id else None,
            "execution": "manifest-inventory-with-optional-osv-enrichment",
        },
    )
    return {
        "project_id": str(project_id),
        **inventory,
        "osv_queries": query_count,
        "matched_advisories": advisory_results,
        "findings_persisted": persisted_advisories,
        "scan_id": str(payload.scan_id) if payload.scan_id else None,
        "advisory_status": "matched" if payload.query_osv else "not_requested",
        "note": inventory["note"] + " OSV matches use exact resolved versions and ecosystem/name identity.",
    }


@router.post("/scans/{scan_id}/source-analysis")
async def analyze_scan_source(
    scan_id: UUID,
    payload: SourceAnalysisRequest,
    principal: Principal = Depends(require_permissions(Permission.SCAN_CREATE)),
) -> dict[str, object]:
    """Persist bounded SAST results into an authorized scan's findings report."""
    try:
        scan, snapshot, project = await _authorized_scan_project(scan_id, principal)
        findings = analyze_source_files(payload.files)
        persisted = 0
        for item in findings:
            record = _source_finding_payload(item, str(project["project_id"]))
            persisted += await record_pipeline_finding(scan_id=scan_id, **record)
        await record_audit_event(
            actor_id=principal.user_id,
            action="scan.source_analysis",
            resource_type="scan",
            resource_id=str(scan_id),
            outcome="completed",
            details={
                "files_analyzed": len(payload.files),
                "findings_detected": len(findings),
                "findings_persisted": persisted,
                "execution": "static-source-only",
                "scope_snapshot_id": scan["scope_snapshot_id"],
            },
        )
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Scan or findings persistence is not configured") from None
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    return {
        "scan_id": str(scan_id),
        "project_id": str(project["project_id"]),
        "files_analyzed": len(payload.files),
        "findings_detected": len(findings),
        "findings_persisted": persisted,
        "findings": [_source_finding_payload(item, str(project["project_id"])) for item in findings],
        "status": "potential_only",
        "note": "Static indicators are persisted as potential findings; no project code was executed.",
    }
