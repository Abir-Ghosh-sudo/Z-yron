"""Executor-driven scan worker. No executor means no scan is executed."""
from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable, Mapping
from typing import Any
from uuid import UUID

from zyron_api.persistence.queue import (
    claim_next_scan, fail_scan, finish_scan, renew_scan_lease, set_scan_stage,
)

logger = logging.getLogger(__name__)
ScanExecutor = Callable[[Mapping[str, Any]], Awaitable[None]]


async def process_one(*, worker_id: str, executor: ScanExecutor) -> bool:
    """Claim and process one scan; stale workers cannot finalize a reclaimed lease."""
    scan = await claim_next_scan(worker_id=worker_id)
    if scan is None:
        return False
    scan_id: UUID = scan["scan_id"]
    async def maintain_lease() -> None:
        while True:
            await asyncio.sleep(20)
            if not await renew_scan_lease(scan_id=scan_id, worker_id=worker_id):
                raise RuntimeError("SCAN_LEASE_LOST")

    try:
        if not await set_scan_stage(scan_id=scan_id, worker_id=worker_id, stage="running"):
            return True
        execution_task = asyncio.create_task(executor(scan))
        heartbeat_task = asyncio.create_task(maintain_lease())
        try:
            done, _ = await asyncio.wait(
                {execution_task, heartbeat_task},
                return_when=asyncio.FIRST_COMPLETED,
            )
            if heartbeat_task in done:
                execution_task.cancel()
                await asyncio.gather(execution_task, return_exceptions=True)
                logger.warning("Scan lease lost during execution: %s", scan_id)
                return True
            await execution_task
        finally:
            heartbeat_task.cancel()
            await asyncio.gather(heartbeat_task, return_exceptions=True)

        if not await set_scan_stage(scan_id=scan_id, worker_id=worker_id, stage="validating"):
            logger.warning("Scan lease lost before validation: %s", scan_id)
            return True
        if not await finish_scan(scan_id=scan_id, worker_id=worker_id):
            logger.warning("Scan lease lost before completion: %s", scan_id)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        logger.exception("Scan executor failed for %s", scan_id)
        await fail_scan(
            scan_id=scan_id,
            worker_id=worker_id,
            error_code=getattr(exc, "error_code", "EXECUTOR_ERROR"),
        )
    return True
        await executor(scan)
        if not await set_scan_stage(scan_id=scan_id, worker_id=worker_id, stage="validating"):
            logger.warning("Scan lease lost before validation: %s", scan_id)
            return True
        if not await finish_scan(scan_id=scan_id, worker_id=worker_id):
            logger.warning("Scan lease lost before completion: %s", scan_id)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        logger.exception("Scan executor failed for %s", scan_id)
        await fail_scan(
            scan_id=scan_id,
            worker_id=worker_id,
            error_code=getattr(exc, "error_code", "EXECUTOR_ERROR"),
        )
    return True


async def run_worker(
    *, worker_id: str, executor: ScanExecutor, poll_interval_seconds: float = 1.0
) -> None:
    """Poll until cancelled. The executor must enforce the immutable authorized scope."""
    if not 0.1 <= poll_interval_seconds <= 30:
        raise ValueError("poll_interval_seconds must be between 0.1 and 30")
    while True:
        worked = await process_one(worker_id=worker_id, executor=executor)
        if not worked:
            await asyncio.sleep(poll_interval_seconds)
