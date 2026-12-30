"""OSV batch-query adapter for package/ecosystem vulnerability matching."""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

import httpx

from zyron_api.vuln_intel.schemas import AdvisoryRecord

OSV_QUERYBATCH = "https://api.osv.dev/v1/querybatch"
MAX_BATCH = 100
MAX_RESPONSE_BYTES = 20 * 1024 * 1024


def normalize_osv(item: dict[str, Any]) -> AdvisoryRecord | None:
    identifier = item.get("id")
    if not isinstance(identifier, str) or not identifier:
        return None
    database_specific = item.get("database_specific")
    database_specific = database_specific if isinstance(database_specific, dict) else {}
    aliases = [value for value in item.get("aliases", []) if isinstance(value, str)] if isinstance(item.get("aliases"), list) else []
    cwes = [value.upper() for value in database_specific.get("cwe_ids", []) if isinstance(value, str) and re.fullmatch(r"CWE-[0-9]{1,6}", value.upper())] if isinstance(database_specific.get("cwe_ids"), list) else []
    affected = []
    for package in item.get("affected", []) if isinstance(item.get("affected"), list) else []:
        if not isinstance(package, dict):
            continue
        pkg = package.get("package")
        if not isinstance(pkg, dict):
            continue
        ecosystem, package_name = pkg.get("ecosystem"), pkg.get("name")
        if (
            not isinstance(ecosystem, str)
            or not ecosystem.strip()
            or len(ecosystem) > 80
            or not isinstance(package_name, str)
            or not package_name.strip()
            or len(package_name) > 300
        ):
            continue
        raw_versions = package.get("versions", [])
        versions = [
            value for value in raw_versions
            if isinstance(value, str) and value.strip() and len(value) <= 128
        ] if isinstance(raw_versions, list) else []
        ranges = package.get("ranges", [])
        ranges = ranges if isinstance(ranges, list) else []
        fixed_versions = []
        for version_range in ranges:
            if not isinstance(version_range, dict):
                continue
            events = version_range.get("events", [])
            if not isinstance(events, list):
                continue
            fixed_versions.extend(
                str(event["fixed"]) for event in events
                if isinstance(event, dict) and isinstance(event.get("fixed"), str)
            )
        affected.append({
            "ecosystem": ecosystem.strip(),
            "name": package_name.strip(),
            "purl": pkg.get("purl") if isinstance(pkg.get("purl"), str) else None,
            "ranges": ranges,
            "versions": versions,
            "fixed_versions": fixed_versions,
        })
    raw = json.dumps(item, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    score = None
    for entry in item.get("severity", []) if isinstance(item.get("severity"), list) else []:
        if isinstance(entry, dict) and entry.get("type") == "CVSS_V3":
            value = entry.get("score")
            if isinstance(value, str) and value.startswith("CVSS:"):
                # OSV stores a CVSS vector here, not a base score. Do not invent a score.
                score = None
                break
    references = item.get("references", [])
    references = [ref["url"] for ref in references if isinstance(ref, dict) and isinstance(ref.get("url"), str)] if isinstance(references, list) else []
    return AdvisoryRecord(
        advisory_id=identifier,
        source="osv",
        aliases=aliases,
        title=str(item.get("summary") or identifier)[:500],
        summary=str(item.get("summary") or "")[:12000],
        details=str(item.get("details") or "")[:50000],
        severity="unknown",
        cvss_score=score,
        cwes=cwes,
        affected=affected,
        references=references,
        published_at=item.get("published"),
        modified_at=item.get("modified"),
        withdrawn=item.get("withdrawn") is True,
        source_modified_at=item.get("modified"),
        raw_digest=hashlib.sha256(raw.encode()).hexdigest(),
    )


async def query_osv_batch(packages: list[dict[str, str]]) -> list[list[AdvisoryRecord]]:
    if not packages or len(packages) > MAX_BATCH:
        raise ValueError("OSV query batch must contain 1..100 packages")
    queries = []
    for package in packages:
        ecosystem = package.get("ecosystem", "").strip()
        name = package.get("name", "").strip()
        if not ecosystem or not name or len(ecosystem) > 80 or len(name) > 300:
            raise ValueError("Invalid package identity")
        query = {"package": {"ecosystem": ecosystem, "name": name}}
        version = package.get("version", "").strip()
        if version:
            if len(version) > 128:
                raise ValueError("Package version is too long")
            query["version"] = version
        queries.append(query)
    async with httpx.AsyncClient(timeout=httpx.Timeout(25, connect=5), follow_redirects=False) as client:
        async with client.stream(
            "POST", OSV_QUERYBATCH, json={"queries": queries},
            headers={"Accept": "application/json", "User-Agent": "Z-yron-Vulnerability-Intelligence/1.0"},
        ) as response:
            response.raise_for_status()
            data = bytearray()
            async for chunk in response.aiter_bytes():
                data.extend(chunk)
                if len(data) > MAX_RESPONSE_BYTES:
                    raise ValueError("OSV response exceeded size limit")
    payload = json.loads(data)
    results = payload.get("results") if isinstance(payload, dict) else None
    if not isinstance(results, list) or len(results) != len(packages):
        raise ValueError("Invalid OSV batch response")
    output = []
    for result in results:
        vulns = result.get("vulns", []) if isinstance(result, dict) else []
        output.append([
            record for item in vulns
            if isinstance(item, dict) and (record := normalize_osv(item)) is not None
        ] if isinstance(vulns, list) else [])
    return output
