"""OSV batch-query adapter for package/ecosystem vulnerability matching."""
from __future__ import annotations
import hashlib, json
from typing import Any
import httpx
from zyron_api.vuln_intel.schemas import AdvisoryRecord
OSV_QUERYBATCH = "https://api.osv.dev/v1/querybatch"
MAX_BATCH = 100

def normalize_osv(item: dict[str, Any]) -> AdvisoryRecord | None:
    identifier = item.get("id")
    if not isinstance(identifier, str) or not identifier: return None
    aliases = [str(value) for value in item.get("aliases", []) if isinstance(value, str)]
    cwes = [str(value).upper() for value in item.get("database_specific", {}).get("cwe_ids", []) if isinstance(value, str)]
    affected = []
    for package in item.get("affected", []) if isinstance(item.get("affected"), list) else []:
        if not isinstance(package, dict): continue
        pkg = package.get("package", {})
        if not isinstance(pkg, dict): continue
        affected.append({"ecosystem": str(pkg.get("ecosystem", "")), "name": str(pkg.get("name", "")), "purl": pkg.get("purl"), "ranges": package.get("ranges", []), "versions": package.get("versions", []), "fixed_versions": [str(event["fixed"]) for r in package.get("ranges", []) if isinstance(r, dict) for event in r.get("events", []) if isinstance(event, dict) and event.get("fixed")]})
    raw = json.dumps(item, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    severity = "unknown"; score = None
    for entry in item.get("severity", []) if isinstance(item.get("severity"), list) else []:
        if isinstance(entry, dict) and entry.get("type") == "CVSS_V3":
            try:
                score = float(entry.get("score", "").split("/")[0]) if "/" not in str(entry.get("score")) else None
            except ValueError: score = None
    return AdvisoryRecord(advisory_id=identifier, source="osv", aliases=aliases, title=str(item.get("summary") or identifier)[:500], summary=str(item.get("summary") or "")[:12000], details=str(item.get("details") or "")[:50000], severity=severity, cvss_score=score, cwes=cwes, affected=affected, references=[ref.get("url") for ref in item.get("references", []) if isinstance(ref, dict) and isinstance(ref.get("url"), str)], published_at=item.get("published"), modified_at=item.get("modified"), withdrawn=bool(item.get("withdrawn")), source_modified_at=item.get("modified"), raw_digest=hashlib.sha256(raw.encode()).hexdigest())

async def query_osv_batch(packages: list[dict[str, str]]) -> list[list[AdvisoryRecord]]:
    if not packages or len(packages) > MAX_BATCH: raise ValueError("OSV query batch must contain 1..100 packages")
    queries = []
    for package in packages:
        ecosystem, name = package.get("ecosystem", "").strip(), package.get("name", "").strip()
        if not ecosystem or not name or len(ecosystem) > 80 or len(name) > 300: raise ValueError("Invalid package identity")
        query = {"package": {"ecosystem": ecosystem, "name": name}}
        if package.get("version"): query["version"] = package["version"]
        queries.append(query)
    async with httpx.AsyncClient(timeout=httpx.Timeout(25, connect=5), follow_redirects=False) as client:
        response = await client.post(OSV_QUERYBATCH, json={"queries": queries}, headers={"Accept": "application/json", "User-Agent": "Z-yron-Vulnerability-Intelligence/1.0"})
        response.raise_for_status(); payload = response.json()
    results = payload.get("results") if isinstance(payload, dict) else None
    if not isinstance(results, list) or len(results) != len(packages): raise ValueError("Invalid OSV batch response")
    return [[record for item in result.get("vulns", []) if isinstance(item, dict) and (record := normalize_osv(item)) is not None] for result in results]
