"""Production scan worker and transactional outbox dispatcher entry point."""
from __future__ import annotations

import asyncio
import os
import socket

from zyron_api.config import validate_runtime_configuration
from zyron_api.persistence.db_pool import close_pool, open_pool
from zyron_api.persistence.outbox_dispatcher import run_outbox_dispatcher
from zyron_api.scans.executor import execute_scan
from zyron_api.worker import run_worker
from zyron_api.vuln_intel.sync import run_vulnerability_intelligence_worker
from zyron_api.vuln_intel.cwe_sync import run_cwe_catalog_worker


async def main() -> None:
    validate_runtime_configuration()
    await open_pool()
    worker_id = os.getenv("ZYRON_WORKER_ID", socket.gethostname())[:128]
    try:
        async with asyncio.TaskGroup() as tasks:
            tasks.create_task(run_worker(worker_id=worker_id, executor=execute_scan))
            tasks.create_task(run_outbox_dispatcher())
            tasks.create_task(run_vulnerability_intelligence_worker())
            tasks.create_task(run_cwe_catalog_worker())
    finally:
        await close_pool()


if __name__ == "__main__":
    asyncio.run(main())
