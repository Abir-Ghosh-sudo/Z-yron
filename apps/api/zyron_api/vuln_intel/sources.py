"""Allow-listed advisory source adapters for NVD CVE API and CISA KEV.

Feed payloads are untrusted data. Requests use HTTPS, strict timeouts, response
bounds, pagination limits and source-specific parsing; no arbitrary URLs are fetched.
"""
from __future__ import annotations
import hashlib
import json
import os
import re
from datetime import UTC, datetime
from typing import Any
import httpx
from zyron_api.vuln_intel.schemas import AdvisoryRecord

NVD_ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_ENDPOINT = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MAX_RESPONSE_BYTES = 20 * 1024 * 1024

def _timestamp(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.astimezone(UTC) if parsed.tzinfo else None
    except ValueError:
        return None

def _description(items: Any) -> str:
    if not isinstance(items, list):
        return ""
    return next((str(item.get("value", ""))[:50000] for item in items if isinstance(item, dict) and item.get("lang") == "en"), "")

def normalize_nvd(item: dict[str, Any]) -> AdvisoryRecord | None:
    cve = item.get("cve")
    if not isinstance(cve, dict) or not isinstance(cve.get("id"), str):
        return None
    identifier = cve["id"].upper()
    descriptions = _description(cve.get("descriptions"))
    weaknesses: set[str] = set()
    for weakness in cve.get("weaknesses", []) if isinstance(cve.get("weaknesses"), list) else []:
        for desc in weakness.get("description", []) if isinstance(weakness, dict) else []:
            value = desc.get("value") if isinstance(desc, dict) else None
            if isinstance(value, str) and re.fullmatch(r"CWE-[0-9]{1,6}", value.upper()):
                weaknesses.add(value.upper())
    affected: dict[tuple[str, str], dict[str, Any]] = {}
    configurations = cve.get("configurations", [])
    def visit(nodes: list[Any]) -> None:
        for node in nodes:
            if not isinstance(node, dict):
                continue
            for match in node.get("cpeMatch", []) if isinstance(node.get("cpeMatch"), list) else []:
                if not isinstance(match, dict) or match.get("vulnerable") is not True:
                    continue
                criteria = str(match.get("criteria", ""))
                parts = criteria.split(":")
                if len(parts) < 6 or parts[2] != "a":
                    continue
                # Excluding lower bounds cannot be represented as inclusive events.
                if match.get("versionStartExcluding"):
                    continue
                name = f"{parts[3]}:{parts[4]}"
                key = ("cpe", name)
                record = affected.setdefault(key, {"ecosystem": "cpe", "name": name, "ranges": [], "versions": [], "fixed_versions": []})
                start = match.get("versionStartIncluding")
                events = []
                if start:
                    events.append({"introduced": str(start)})
                elif parts[5] == "*":
                    events.append({"introduced": "0"})
                elif parts[5] != "-":
                    events.append({"introduced": str(parts[5])})
                if match.get("versionEndExcluding"):
                    events.append({"fixed": str(match["versionEndExcluding"])})
                elif match.get("versionEndIncluding"):
                    events.append({"last_affected": str(match["versionEndIncluding"])})
                if events:
                    record["ranges"].append({"type": "ECOSYSTEM", "events": events})
                if match.get("versionEndExcluding"):
                    record["fixed_versions"].append(str(match["versionEndExcluding"]))
            visit(node.get("children", []) if isinstance(node.get("children"), list) else [])
            visit(node.get("nodes", []) if isinstance(node.get("nodes"), list) else [])
    visit(configurations if isinstance(configurations, list) else [])
    score = None
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key, []) if isinstance(metrics, dict) else []
        if not isinstance(entries, list):
            continue
        candidates = []
        for index, metric in enumerate(entries):
            if not isinstance(metric, dict):
                continue
            cvss_data = metric.get("cvssData")
            candidate = cvss_data.get("baseScore") if isinstance(cvss_data, dict) else None
            if isinstance(candidate, bool) or not isinstance(candidate, (int, float)):
                continue
            if not 0 <= candidate <= 10:
                continue
            source = str(metric.get("source", "")).casefold()
            metric_type = str(metric.get("type", "")).casefold()
            priority = (0 if source == "nvd@nist.gov" else 1, 0 if metric_type == "primary" else 1, index)
            candidates.append((priority, float(candidate)))
        if candidates:
            score = min(candidates, key=lambda item: item[0])[1]
            break
    severity = "unknown"
    if score is not None:
        severity = "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score > 0 else "none"
    raw = json.dumps(item, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    references = cve.get("references", [])
    refs = [ref.get("url") for ref in references if isinstance(ref, dict) and isinstance(ref.get("url"), str)] if isinstance(references, list) else []
    return AdvisoryRecord(advisory_id=identifier, source="nvd", aliases=[], title=f"{identifier}: {descriptions[:300] or 'Security vulnerability'}", summary=descriptions[:12000], details=descriptions, severity=severity, cvss_score=score, cwes=sorted(weaknesses), affected=list(affected.values()), references=refs, published_at=_timestamp(cve.get("published")), modified_at=_timestamp(cve.get("lastModified")), source_modified_at=_timestamp(cve.get("lastModified")), raw_digest=hashlib.sha256(raw.encode()).hexdigest())

async def fetch_nvd_page(*, start_index: int = 0, results_per_page: int = 2000, modified_since: datetime | None = None) -> dict[str, Any]:
    if start_index < 0 or not 1 <= results_per_page <= 2000:
        raise ValueError("Invalid NVD pagination")
    params: dict[str, Any] = {"startIndex": start_index, "resultsPerPage": results_per_page}
    if modified_since:
        if modified_since.tzinfo is None:
            raise ValueError("modified_since must be timezone-aware")
        params["lastModStartDate"] = modified_since.astimezone(UTC).isoformat().replace("+00:00", "Z")
        params["lastModEndDate"] = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    headers = {"User-Agent": "Z-yron-Vulnerability-Intelligence/1.0", "Accept": "application/json"}
    api_key = os.getenv("NVD_API_KEY", "").strip()
    if api_key:
        headers["apiKey"] = api_key
    async with httpx.AsyncClient(timeout=httpx.Timeout(30, connect=5), follow_redirects=False, headers=headers) as client:
        async with client.stream("GET", NVD_ENDPOINT, params=params) as response:
            response.raise_for_status()
            data = bytearray()
            async for chunk in response.aiter_bytes():
                data.extend(chunk)
                if len(data) > MAX_RESPONSE_BYTES:
                    raise ValueError("NVD response exceeded size limit")
    payload = json.loads(data)
    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        raise ValueError("Invalid NVD response")
    return payload

async def fetch_cisa_kev() -> dict[str, Any]:
    async with httpx.AsyncClient(timeout=httpx.Timeout(20, connect=5), follow_redirects=False, headers={"User-Agent": "Z-yron-Vulnerability-Intelligence/1.0"}) as client:
        async with client.stream("GET", KEV_ENDPOINT) as response:
            response.raise_for_status()
            data = bytearray()
            async for chunk in response.aiter_bytes():
                data.extend(chunk)
                if len(data) > MAX_RESPONSE_BYTES:
                    raise ValueError("CISA KEV response exceeded size limit")
    payload = json.loads(data)
    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        raise ValueError("Invalid CISA KEV response")
    return payload
