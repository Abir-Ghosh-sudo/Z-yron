"""Scheduled MITRE CWE catalog synchronization."""
from __future__ import annotations
import asyncio
import logging
from datetime import UTC, datetime, timedelta
import httpx
from zyron_api.persistence.cwe_catalog import get_cwe_catalog_state, upsert_cwe_weaknesses, update_cwe_catalog_state
from zyron_api.vuln_intel.cwe_catalog import parse_cwe_catalog
logger = logging.getLogger(__name__)
CWE_ARCHIVE_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"

async def sync_cwe_catalog() -> dict[str, int]:
    await update_cwe_catalog_state(error_code="SYNC_RUNNING")
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(60, connect=8), follow_redirects=False, headers={"User-Agent":"Z-yron-Vulnerability-Intelligence/1.0"}) as client:
            async with client.stream("GET", CWE_ARCHIVE_URL, headers={"Accept":"application/zip"}) as response:
                response.raise_for_status()
                data=bytearray()
                async for chunk in response.aiter_bytes():
                    data.extend(chunk)
                    if len(data) > 25 * 1024 * 1024:
                        raise ValueError("CWE archive exceeded 25 MB")
        entries=parse_cwe_catalog(bytes(data))
        saved=await upsert_cwe_weaknesses(entries)
        await update_cwe_catalog_state(error_code=None,weakness_count=len(entries),catalog_version="latest")
        return {"weaknesses_seen":len(entries),"weaknesses_upserted":saved}
    except Exception:
        logger.exception("MITRE CWE catalog synchronization failed")
        await update_cwe_catalog_state(error_code="CWE_SYNC_FAILED")
        raise

async def run_cwe_catalog_worker(*, interval_seconds: int = 604800) -> None:
    if not 3600 <= interval_seconds <= 2592000:
        raise ValueError("CWE sync interval must be between one hour and 30 days")
    while True:
        state=await get_cwe_catalog_state()
        if state is None or state.get("last_success") is None or (state["last_success"] < datetime.now(UTC) - timedelta(seconds=interval_seconds)):
            try:
                await sync_cwe_catalog()
            except Exception:
                logger.warning("CWE catalog sync will retry on next interval")
        await asyncio.sleep(min(interval_seconds,3600))
