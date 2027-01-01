"""Dedicated vulnerability-feed and CWE catalog synchronization worker."""
from __future__ import annotations

import asyncio

from zyron_api.config import validate_runtime_configuration
from zyron_api.persistence.db_pool import close_pool, open_pool
from zyron_api.vuln_intel.cwe_sync import run_cwe_catalog_worker
from zyron_api.vuln_intel.sync import run_vulnerability_intelligence_worker


async def main() -> None:
    validate_runtime_configuration()
    await open_pool()
    try:
        async with asyncio.TaskGroup() as tasks:
            tasks.create_task(run_vulnerability_intelligence_worker())
            tasks.create_task(run_cwe_catalog_worker())
    finally:
        await close_pool()


if __name__ == "__main__":
    asyncio.run(main())
