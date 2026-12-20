"""Transactional PostgreSQL outbox primitives."""
from __future__ import annotations

import json
from typing import Any
from uuid import UUID


def validate_event(
    *, aggregate_type: str, aggregate_id: str, event_type: str, payload: dict[str, Any]
) -> None:
    if not aggregate_type or len(aggregate_type) > 80:
        raise ValueError("aggregate_type must contain 1 to 80 characters")
    if not aggregate_id or len(aggregate_id) > 200:
        raise ValueError("aggregate_id must contain 1 to 200 characters")
    if not event_type or len(event_type) > 120:
        raise ValueError("event_type must contain 1 to 120 characters")
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=True)
    if len(encoded.encode("utf-8")) > 32_768:
        raise ValueError("outbox payload exceeds 32 KiB")


async def enqueue_event(
    cursor: Any,
    *,
    aggregate_type: str,
    aggregate_id: str,
    event_type: str,
    payload: dict[str, Any],
) -> UUID:
    """Insert an event using the caller's transaction and return its stable ID."""
    validate_event(
        aggregate_type=aggregate_type,
        aggregate_id=aggregate_id,
        event_type=event_type,
        payload=payload,
    )
    await cursor.execute(
        """
        INSERT INTO outbox_events (
            aggregate_type, aggregate_id, event_type, payload
        ) VALUES (%s, %s, %s, %s::jsonb)
        RETURNING event_id
        """,
        (aggregate_type, aggregate_id, event_type, json.dumps(payload)),
    )
    row = await cursor.fetchone()
    return row["event_id"] if isinstance(row, dict) else row[0]
