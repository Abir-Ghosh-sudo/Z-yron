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
GHSA_ENDPOINT = "https://api.github.com/advisories"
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

    def expression_for_node(node: dict[str, Any]) -> dict[str, Any]:
        operator = str(node.get("operator", "OR")).upper()
        if operator not in {"AND", "OR"}:
            operator = "OR"
        children: list[dict[str, Any]] = []
        matches = node.get("cpeMatch", [])
        if isinstance(matches, list):
            for match in matches:
                if not isinstance(match, dict):
                    continue
                criteria = match.get("criteria")
                if not isinstance(criteria, str) or not criteria.startswith("cpe:2.3:"):
                    continue
                children.append({
                    "kind": "cpe", "criteria": criteria,
                    "vulnerable": match.get("vulnerable") is True,
                    "versionStartIncluding": match.get("versionStartIncluding"),
                    "versionStartExcluding": match.get("versionStartExcluding"),
                    "versionEndIncluding": match.get("versionEndIncluding"),
                    "versionEndExcluding": match.get("versionEndExcluding"),
                })
        nested = node.get("children", node.get("nodes", []))
        if isinstance(nested, list):
            children.extend(expression_for_node(child) for child in nested if isinstance(child, dict))
        return {"kind": "operator", "operator": operator,
                "negate": node.get("negate") is True, "children": children}

    configurations = cve.get("configurations", [])
    expressions = []
    if isinstance(configurations, list):
        for configuration in configurations:
            if isinstance(configuration, dict):
                expressions.append(expression_for_node({
                    "operator": configuration.get("operator", "OR"),
                    "negate": configuration.get("negate") is True,
                    "nodes": configuration.get("nodes", []),
                }))

    def collect_vulnerable_leaves(
        expression: dict[str, Any], root_expression: dict[str, Any] | None = None,
    ) -> None:
        root_expression = root_expression or expression
        for child in expression.get("children", []):
            if child.get("kind") == "operator":
                collect_vulnerable_leaves(child, root_expression)
                continue
            if child.get("vulnerable") is not True or child.get("versionStartExcluding"):
                continue
            parts = str(child.get("criteria", "")).split(":")
            if len(parts) < 6 or parts[2] not in {"a", "o", "h"}:
                continue
            name = f"{parts[3]}:{parts[4]}"
            record = affected.setdefault(
                ("cpe", name),
                {"ecosystem": "cpe", "name": name, "ranges": [],
                 "versions": [], "fixed_versions": []},
            )
            record["ranges"].append({
                "type": "NVD_CPE_CONFIGURATION", "expression": root_expression,
            })
            fixed = child.get("versionEndExcluding")
            if isinstance(fixed, str):
                record["fixed_versions"].append(fixed)

    for expression in expressions:
        collect_vulnerable_leaves(expression)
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


def normalize_ghsa(item: dict[str, Any]) -> AdvisoryRecord | None:
    """Normalize a reviewed GitHub Security Advisory with source provenance."""
    identifier = item.get("ghsa_id")
    if not isinstance(identifier, str) or not re.fullmatch(
        r"GHSA-[23456789cfghjmpqrstvwx]{4}-[23456789cfghjmpqrstvwx]{4}-[23456789cfghjmpqrstvwx]{4}",
        identifier, re.I,
    ):
        return None
    aliases = []
    cve_id = item.get("cve_id")
    if isinstance(cve_id, str) and re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve_id, re.I):
        aliases.append(cve_id.upper())
    cwes = []
    raw_cwes = item.get("cwes", [])
    if isinstance(raw_cwes, list):
        for entry in raw_cwes:
            value = entry.get("cwe_id") if isinstance(entry, dict) else None
            if isinstance(value, str) and re.fullmatch(r"CWE-[0-9]{1,6}", value, re.I):
                cwes.append(value.upper())
    ecosystem_aliases = {
        "pip": "PyPI", "pypi": "PyPI", "npm": "npm", "maven": "Maven",
        "rubygems": "RubyGems", "nuget": "NuGet", "go": "Go",
        "rust": "crates.io", "composer": "Packagist", "erlang": "Hex",
        "pub": "Pub", "swift": "SwiftURL", "actions": "GitHub Actions",
    }
    affected = []
    vulnerabilities = item.get("vulnerabilities", [])
    if isinstance(vulnerabilities, list):
        for vulnerability in vulnerabilities[:200]:
            if not isinstance(vulnerability, dict):
                continue
            package = vulnerability.get("package")
            if not isinstance(package, dict):
                continue
            ecosystem, name = package.get("ecosystem"), package.get("name")
            if not isinstance(ecosystem, str) or not isinstance(name, str) or not name.strip():
                continue
            ecosystem = ecosystem_aliases.get(ecosystem.casefold(), ecosystem)
            raw_range = vulnerability.get("vulnerable_version_range")
            first_patched = vulnerability.get("first_patched_version")
            fixed = (first_patched.get("identifier") if isinstance(first_patched, dict) else first_patched if isinstance(first_patched, str) else None)
            affected.append({
                "ecosystem": ecosystem, "name": name.strip()[:300],
                "ranges": ([{"type": "GHSA_RANGE", "raw": raw_range[:512]}]
                           if isinstance(raw_range, str) and raw_range.strip() else []),
                "versions": [],
                "fixed_versions": [fixed] if isinstance(fixed, str) and fixed else [],
            })
    cvss = item.get("cvss")
    score = cvss.get("score") if isinstance(cvss, dict) else None
    if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 10:
        score = None
    severity = str(item.get("severity") or "unknown").casefold()
    if severity not in {"critical", "high", "medium", "low", "unknown"}:
        severity = "unknown"
    references = item.get("references", [])
    refs = [
        entry if isinstance(entry, str) else entry.get("url")
        for entry in references
        if isinstance(entry, str) or (isinstance(entry, dict) and isinstance(entry.get("url"), str))
    ] if isinstance(references, list) else []
    published, modified = item.get("published_at"), item.get("updated_at") or item.get("published_at")
    raw = json.dumps(item, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return AdvisoryRecord(
        advisory_id=identifier.upper(), source="ghsa", aliases=aliases,
        title=str(item.get("summary") or identifier)[:500],
        summary=str(item.get("summary") or "")[:12000],
        details=str(item.get("description") or "")[:50000],
        severity=severity, cvss_score=float(score) if score is not None else None,
        cwes=sorted(set(cwes)), affected=affected, references=refs,
        published_at=_timestamp(published), modified_at=_timestamp(modified),
        withdrawn=_timestamp(item.get("withdrawn_at")) is not None,
        source_modified_at=_timestamp(modified),
        raw_digest=hashlib.sha256(raw.encode()).hexdigest(),
    )


async def fetch_ghsa_page(
    *, updated_since: datetime, page: int = 1, per_page: int = 100,
) -> list[dict[str, Any]]:
    """Fetch one bounded page from GitHub's public reviewed advisory feed."""
    if updated_since.tzinfo is None or not 1 <= page <= 100 or not 1 <= per_page <= 100:
        raise ValueError("Invalid GHSA feed pagination")
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "Z-yron-Vulnerability-Intelligence/1.0",
    }
    token = os.getenv("GHSA_API_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    params = {
        "type": "reviewed", "updated": f">={updated_since.astimezone(UTC).strftime('%Y-%m-%dT%H:%M:%SZ')}",
        "sort": "updated", "direction": "asc", "per_page": per_page, "page": page,
    }
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(30, connect=5), follow_redirects=False, headers=headers,
    ) as client:
        async with client.stream("GET", GHSA_ENDPOINT, params=params) as response:
            response.raise_for_status()
            data = bytearray()
            async for chunk in response.aiter_bytes():
                data.extend(chunk)
                if len(data) > MAX_RESPONSE_BYTES:
                    raise ValueError("GHSA response exceeded size limit")
    payload = json.loads(data)
    if not isinstance(payload, list) or any(not isinstance(item, dict) for item in payload):
        raise ValueError("Invalid GHSA feed response")
    return payload
