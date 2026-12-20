"""Production worker entry point. No arbitrary or unscoped executor is exposed."""
from __future__ import annotations

import asyncio
import os
import socket

from zyron_api.config import validate_runtime_configuration
from zyron_api.persistence.db_pool import close_pool, open_pool
from zyron_api.scans.executor import execute_scan
from zyron_api.worker import run_worker


async def main() -> None:
    validate_runtime_configuration()
    await open_pool()
    worker_id = os.getenv("ZYRON_WORKER_ID", socket.gethostname())[:128]
    try:
        await run_worker(worker_id=worker_id, executor=execute_scan)
    finally:
        await close_pool()


if __name__ == "__main__":
    asyncio.run(main())
