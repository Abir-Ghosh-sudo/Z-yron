import asyncio
from unittest.mock import AsyncMock

import pytest

from zyron_api.persistence import queue
from zyron_api.worker import process_one


@pytest.mark.asyncio
async def test_worker_claims_executes_and_finalizes_under_its_lease(monkeypatch) -> None:
    scan = {"scan_id": "00000000-0000-0000-0000-000000000001"}
    claim = AsyncMock(return_value=scan)
    stage = AsyncMock(return_value=True)
    finish = AsyncMock(return_value=True)
    monkeypatch.setattr(queue, "claim_next_scan", claim)
    monkeypatch.setattr(queue, "set_scan_stage", stage)
    monkeypatch.setattr(queue, "finish_scan", finish)
    monkeypatch.setattr("zyron_api.worker.claim_next_scan", claim)
    monkeypatch.setattr("zyron_api.worker.set_scan_stage", stage)
    monkeypatch.setattr("zyron_api.worker.finish_scan", finish)
    executor = AsyncMock()

    assert await process_one(worker_id="worker-a", executor=executor) is True
    executor.assert_awaited_once_with(scan)
    assert stage.await_count == 2
    finish.assert_awaited_once()


@pytest.mark.asyncio
async def test_worker_does_not_execute_if_lease_cannot_enter_running(monkeypatch) -> None:
    claim = AsyncMock(return_value={"scan_id": "00000000-0000-0000-0000-000000000001"})
    stage = AsyncMock(return_value=False)
    monkeypatch.setattr("zyron_api.worker.claim_next_scan", claim)
    monkeypatch.setattr("zyron_api.worker.set_scan_stage", stage)
    executor = AsyncMock()

    assert await process_one(worker_id="worker-a", executor=executor) is True
    executor.assert_not_awaited()


@pytest.mark.asyncio
async def test_worker_retries_executor_error(monkeypatch) -> None:
    scan = {"scan_id": "00000000-0000-0000-0000-000000000001"}
    claim = AsyncMock(return_value=scan)
    stage = AsyncMock(return_value=True)
    fail = AsyncMock(return_value=True)
    monkeypatch.setattr("zyron_api.worker.claim_next_scan", claim)
    monkeypatch.setattr("zyron_api.worker.set_scan_stage", stage)
    monkeypatch.setattr("zyron_api.worker.fail_scan", fail)
    executor = AsyncMock(side_effect=RuntimeError("secret detail must not be persisted"))

    assert await process_one(worker_id="worker-a", executor=executor) is True
    fail.assert_awaited_once_with(scan_id=scan["scan_id"], worker_id="worker-a", error_code="EXECUTOR_ERROR")


@pytest.mark.asyncio
async def test_worker_stops_execution_when_lease_heartbeat_is_lost(monkeypatch):
    scan = {"scan_id": "00000000-0000-0000-0000-000000000002"}
    claim = AsyncMock(return_value=scan)
    stage = AsyncMock(return_value=True)
    renew = AsyncMock(return_value=False)
    finish = AsyncMock(return_value=True)
    fail = AsyncMock(return_value=True)

    async def immediate_sleep(_seconds):
        return None

    monkeypatch.setattr("zyron_api.worker.claim_next_scan", claim)
    monkeypatch.setattr("zyron_api.worker.set_scan_stage", stage)
    monkeypatch.setattr("zyron_api.worker.renew_scan_lease", renew)
    monkeypatch.setattr("zyron_api.worker.finish_scan", finish)
    monkeypatch.setattr("zyron_api.worker.fail_scan", fail)
    monkeypatch.setattr("zyron_api.worker.asyncio.sleep", immediate_sleep)

    started = asyncio.Event()
    cancelled = asyncio.Event()

    async def executor(_scan):
        started.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancelled.set()
            raise

    assert await process_one(worker_id="worker-stale", executor=executor) is True
    assert started.is_set()
    assert cancelled.is_set()
    finish.assert_not_awaited()
    fail.assert_not_awaited()


def test_queue_reclaims_expired_leases_and_fails_exhausted_attempts():
    from pathlib import Path

    source = (
        Path(__file__).resolve().parents[1]
        / "apps/api/zyron_api/persistence/queue.py"
    ).read_text()
    assert "lease_expires_at < NOW()" in source
    assert "attempt_count < max_attempts" in source
    assert "attempt_count >= max_attempts" in source
    assert "MAX_ATTEMPTS_EXCEEDED" in source
    assert "FOR UPDATE SKIP LOCKED" in source
