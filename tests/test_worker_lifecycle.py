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
