"""Authenticated vulnerability intelligence and finding-context API."""
from __future__ import annotations
from typing import Any, Literal
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from zyron_api.auth.dependencies import Principal, require_permissions
from zyron_api.auth.rbac import Permission
from zyron_api.persistence.vuln_intel import graph_for_advisory, list_advisories, list_feed_state, retrieve_finding_knowledge, record_feed_result, upsert_advisories
from zyron_api.persistence.cwe_catalog import get_cwe_catalog_state, search_cwe_weaknesses
from zyron_api.vuln_intel.cwe_sync import sync_cwe_catalog
from zyron_api.vuln_intel.freshness import feed_health
from zyron_api.vuln_intel.curated import get_curated_remediation
from zyron_api.vuln_intel.osv import query_osv_batch
from zyron_api.vuln_intel.sync import sync_cisa_kev, sync_ghsa, sync_nvd
from zyron_api.vuln_intel.versioning import package_is_affected
router = APIRouter(prefix="/api/v1/vulnerability-intelligence", tags=["vulnerability-intelligence"])
class PackageQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ecosystem: str = Field(min_length=1, max_length=80)
    name: str = Field(min_length=1, max_length=300)
    version: str = Field(min_length=1, max_length=128)
class CPEInventoryComponent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ecosystem: Literal["cpe"] = "cpe"
    name: str = Field(min_length=3, max_length=300)
    version: str = Field(min_length=1, max_length=128)


class FindingContextRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=3, max_length=500)
    description: str = Field(default="", max_length=4000)
    cwes: list[str] = Field(default_factory=list, max_length=20)
    package: str | None = Field(default=None, max_length=300)
    version: str | None = Field(default=None, max_length=128)
    inventory: list[CPEInventoryComponent] = Field(default_factory=list, max_length=100)
@router.get("/advisories")
async def advisories(query: str | None = None, cwe: str | None = None, limit: int = 50, _principal: Principal = Depends(require_permissions(Permission.KNOWLEDGE_READ))) -> dict[str, Any]:
    if limit < 1 or limit > 100:
        raise HTTPException(422, "limit must be 1..100")
    return {"advisories": await list_advisories(query=query, cwe=cwe, limit=limit)}
@router.get("/advisories/{advisory_id}/graph")
async def advisory_graph(advisory_id: str, _principal: Principal = Depends(require_permissions(Permission.KNOWLEDGE_READ))) -> dict[str, Any]:
    if len(advisory_id) > 160:
        raise HTTPException(422, "Invalid advisory identifier")
    return await graph_for_advisory(advisory_id)
@router.get("/freshness")
async def freshness(_principal: Principal = Depends(require_permissions(Permission.KNOWLEDGE_READ))) -> dict[str, Any]:
    return {"feeds": feed_health(await list_feed_state()), "cwe_catalog": await get_cwe_catalog_state()}

@router.get("/weaknesses")
async def weaknesses(query: str | None = None, cwe_id: str | None = None, limit: int = 50, _principal: Principal = Depends(require_permissions(Permission.KNOWLEDGE_READ))) -> dict[str, Any]:
    if limit < 1 or limit > 100:
        raise HTTPException(422, "limit must be 1..100")
    return {"weaknesses": await search_cwe_weaknesses(query=query, cwe_id=cwe_id, limit=limit)}

@router.post("/sync/cwe")
async def trigger_cwe_sync(_principal: Principal = Depends(require_permissions(Permission.KNOWLEDGE_WRITE))) -> dict[str, Any]:
    try:
        return await sync_cwe_catalog()
    except Exception:
        raise HTTPException(503, "MITRE CWE catalog synchronization failed") from None
@router.post("/sync/nvd")
async def trigger_nvd_sync(_principal: Principal = Depends(require_permissions(Permission.KNOWLEDGE_WRITE))) -> dict[str, Any]:
    try:
        return await sync_nvd(max_pages=10)
    except Exception:
        raise HTTPException(503, "NVD synchronization failed; inspect feed health") from None
@router.post("/sync/cisa-kev")
async def trigger_kev_sync(_principal: Principal = Depends(require_permissions(Permission.KNOWLEDGE_WRITE))) -> dict[str, Any]:
    try:
        return await sync_cisa_kev()
    except Exception:
        raise HTTPException(503, "CISA KEV synchronization failed; inspect feed health") from None
@router.post("/sync/ghsa")
async def trigger_ghsa_sync(_principal: Principal = Depends(require_permissions(Permission.KNOWLEDGE_WRITE))) -> dict[str, Any]:
    try:
        return await sync_ghsa(max_pages=10)
    except Exception:
        raise HTTPException(503, "GHSA synchronization failed; inspect feed health") from None
@router.post("/packages/query")
async def query_packages(payload: list[PackageQuery], _principal: Principal = Depends(require_permissions(Permission.KNOWLEDGE_WRITE))) -> dict[str, Any]:
    if not payload or len(payload) > 100:
        raise HTTPException(422, "Submit 1..100 packages")
    try:
        results = await query_osv_batch([item.model_dump() for item in payload])
        records = [record for group in results for record in group]
        persisted = await upsert_advisories(records)
        await record_feed_result(source="osv", seen=len(records), upserted=persisted)
    except Exception:
        try:
            await record_feed_result(
                source="osv", seen=0, upserted=0, error_code="OSV_QUERY_FAILED",
            )
        except Exception:
            pass
        raise HTTPException(503, "OSV query or persistence service is unavailable") from None
    return {"results": [{"package": item.model_dump(), "advisories": [record.model_dump(mode="json") for record in records]} for item, records in zip(payload, results, strict=True)], "records_persisted": persisted}
@router.post("/finding-context")
async def finding_context(payload: FindingContextRequest, _principal: Principal = Depends(require_permissions(Permission.KNOWLEDGE_READ))) -> dict[str, Any]:
    query = " ".join([payload.title, payload.description, *payload.cwes])
    records = await retrieve_finding_knowledge(query=query, cwes=payload.cwes, package=payload.package, version=payload.version, limit=20)
    if payload.package and payload.version:
        supplied_inventory = [item.model_dump() for item in payload.inventory]
        for record in records:
            matches = []
            for affected in record.get("affected", []):
                ecosystem = str(affected.get("ecosystem", ""))
                inventory = supplied_inventory
                if ecosystem.casefold() == "cpe" and not any(
                    str(component.get("name", "")).casefold() == payload.package.casefold()
                    and str(component.get("version", "")) == payload.version
                    for component in supplied_inventory
                ):
                    inventory = [
                        component for component in supplied_inventory
                        if str(component.get("name", "")).casefold() != payload.package.casefold()
                    ]
                    inventory.append({
                        "ecosystem": "cpe", "name": payload.package, "version": payload.version,
                    })
                matches.append(package_is_affected(
                    ecosystem=ecosystem,
                    package_name=payload.package,
                    installed_version=payload.version,
                    affected_packages=[affected],
                    inventory=inventory,
                ))
            record["version_match"] = any(matches)
    curated = get_curated_remediation(payload.cwes)
    weakness_definitions = []
    for cwe_id in payload.cwes[:20]:
        weakness_definitions.extend(await search_cwe_weaknesses(cwe_id=cwe_id, limit=1))
    return {"advisories": records, "cwe_definitions": weakness_definitions, "curated_remediation": curated, "count": len(records), "note": "Retrieved advisories and CWE guidance are contextual evidence only, not independently verified findings."}
