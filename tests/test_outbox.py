import json
from unittest.mock import AsyncMock

import pytest

from zyron_api.persistence.outbox import enqueue_event, validate_event


def test_outbox_rejects_oversized_payload():
    with pytest.raises(ValueError, match="32 KiB"):
        validate_event(
            aggregate_type="scan",
            aggregate_id="scan-1",
            event_type="scan.queued",
            payload={"large": "x" * 40_000},
        )


def test_outbox_rejects_empty_event_identity():
    with pytest.raises(ValueError, match="aggregate_type"):
        validate_event(
            aggregate_type="",
            aggregate_id="scan-1",
            event_type="scan.queued",
            payload={},
        )


@pytest.mark.asyncio
async def test_enqueue_uses_callers_transaction_and_returns_event_id():
    cursor = AsyncMock()
    cursor.fetchone.return_value = {"event_id": "event-1"}
    event_id = await enqueue_event(
        cursor,
        aggregate_type="scan",
        aggregate_id="scan-1",
        event_type="scan.queued",
        payload={"scan_id": "scan-1"},
    )
    assert event_id == "event-1"
    args = cursor.execute.await_args.args
    assert "INSERT INTO outbox_events" in args[0]
    assert json.loads(args[1][3]) == {"scan_id": "scan-1"}
