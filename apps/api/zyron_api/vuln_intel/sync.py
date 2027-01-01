"""Bounded scheduled ingestion for NVD CVEs and CISA KEV."""
from __future__ import annotations
import asyncio
import hashlib
import json
import logging
import os
from datetime import UTC, datetime, timedelta
from zyron_api.persistence.vuln_intel import list_feed_state, record_feed_result, upsert_advisories
from zyron_api.vuln_intel.schemas import AdvisoryRecord
from zyron_api.vuln_intel.sources import fetch_cisa_kev, fetch_ghsa_page, fetch_nvd_page, normalize_ghsa, normalize_nvd
logger = logging.getLogger(__name__)
async def sync_nvd(*, max_pages: int = 10) -> dict[str, int]:
    if not 1 <= max_pages <= 20:
        raise ValueError("max_pages must be between 1 and 20")
    state = {row["source"]: row for row in await list_feed_state()}.get("nvd", {})
    cursor = state.get("last_modified_cursor") or datetime.now(UTC) - timedelta(days=30)
    start = 0
    seen = 0
    saved = 0
    newest = cursor
    total_results = 0
    try:
        for _ in range(max_pages):
            payload = await fetch_nvd_page(start_index=start, results_per_page=2000, modified_since=cursor)
            items = payload["vulnerabilities"]
            seen += len(items)
            records = [record for item in items if isinstance(item, dict) and (record := normalize_nvd(item)) is not None]
            saved += await upsert_advisories(records)
            for record in records:
                if record.modified_at and record.modified_at > newest:
                    newest = record.modified_at
            start += len(items)
            total_results = int(payload.get("totalResults", start))
            if not items or start >= total_results:
                break
            await asyncio.sleep(0.7 if os.getenv("NVD_API_KEY", "").strip() else 6.1)
        if start < total_results:
            raise RuntimeError("NVD_PAGE_BUDGET_EXCEEDED")
        await record_feed_result(source="nvd", seen=seen, upserted=saved, modified_cursor=newest)
        return {"records_seen": seen, "records_upserted": saved}
    except Exception:
        logger.exception("NVD feed synchronization failed")
        await record_feed_result(source="nvd", seen=seen, upserted=saved, error_code="NVD_SYNC_FAILED")
        raise
async def sync_cisa_kev() -> dict[str, int]:
    """Import the complete bounded CISA KEV feed or reject it without partial writes."""
    seen = 0
    saved = 0
    try:
        payload = await fetch_cisa_kev()
        items = payload.get("vulnerabilities") if isinstance(payload, dict) else None
        if not isinstance(items, list):
            raise ValueError("Invalid CISA KEV response")
        seen = len(items)
        if seen > 20000:
            raise ValueError("CISA_KEV_RECORD_LIMIT_EXCEEDED")

        records = []
        for item in items:
            if not isinstance(item, dict) or not isinstance(item.get("cveID"), str):
                continue
            cve = item["cveID"].strip().upper()
            if not cve:
                continue
            raw = json.dumps(item, sort_keys=True, separators=(",", ":"))
            reference = (
                "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
                f"?search_api_fulltext={cve}"
            )
            records.append(AdvisoryRecord(
                advisory_id=cve, source="cisa_kev", aliases=[],
                title=f"{cve}: {str(item.get('vulnerabilityName') or 'Known exploited vulnerability')[:450]}",
                summary=str(item.get("shortDescription") or "")[:12000],
                details=(
                    "Known Exploited Vulnerabilities catalog entry. "
                    f"Vendor: {item.get('vendorProject','unknown')}; "
                    f"product: {item.get('product','unknown')}; "
                    f"required action: {item.get('requiredAction','')}"
                ),
                severity="high", cwes=[],
                affected=[{
                    "ecosystem": "cpe",
                    "name": f"{item.get('vendorProject','unknown')}:{item.get('product','unknown')}",
                    "ranges": [], "versions": [], "fixed_versions": [],
                }],
                references=[reference],
                raw_digest=hashlib.sha256(raw.encode()).hexdigest(),
            ))
        saved = await upsert_advisories(records)
        await record_feed_result(source="cisa_kev", seen=seen, upserted=saved)
        return {"records_seen": seen, "records_upserted": saved}
    except Exception:
        logger.exception("CISA KEV feed synchronization failed")
        await record_feed_result(
            source="cisa_kev", seen=seen, upserted=saved,
            error_code="CISA_KEV_SYNC_FAILED",
        )
        raise


async def sync_ghsa(*, max_pages: int = 10) -> dict[str, int]:
    """Incrementally synchronize reviewed GHSA records using durable feed state."""
    if not 1 <= max_pages <= 20:
        raise ValueError("max_pages must be between 1 and 20")
    state = {row["source"]: row for row in await list_feed_state()}.get("ghsa", {})
    cursor = state.get("last_modified_cursor") or datetime.now(UTC) - timedelta(days=30)
    newest, seen, saved = cursor, 0, 0
    try:
        for page in range(1, max_pages + 1):
            items = await fetch_ghsa_page(updated_since=cursor, page=page, per_page=100)
            seen += len(items)
            records = [record for item in items if (record := normalize_ghsa(item)) is not None]
            saved += await upsert_advisories(records)
            for record in records:
                if record.source_modified_at and record.source_modified_at > newest:
                    newest = record.source_modified_at
            if len(items) < 100:
                break
            await asyncio.sleep(1.1 if not os.getenv("GHSA_API_TOKEN", "").strip() else 0.2)
        else:
            raise RuntimeError("GHSA_PAGE_BUDGET_EXCEEDED")
        await record_feed_result(source="ghsa", seen=seen, upserted=saved, modified_cursor=newest)
        return {"records_seen": seen, "records_upserted": saved}
    except Exception:
        logger.exception("GHSA feed synchronization failed")
        await record_feed_result(source="ghsa", seen=seen, upserted=saved, error_code="GHSA_SYNC_FAILED")
        raise


async def run_vulnerability_intelligence_worker(*, interval_seconds: int = 21600) -> None:
    if not 300 <= interval_seconds <= 86400:
        raise ValueError("interval_seconds must be between 300 and 86400")
    while True:
        try:
            await sync_nvd()
        except Exception:
            logger.warning("NVD sync will retry on next interval")
        try:
            await sync_cisa_kev()
        except Exception:
            logger.exception("CISA KEV sync will retry on next interval")
        try:
            await sync_ghsa()
        except Exception:
            logger.exception("GHSA sync will retry on next interval")
        await asyncio.sleep(interval_seconds)
