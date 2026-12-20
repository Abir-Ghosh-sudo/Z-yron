"""At-least-once PostgreSQL outbox delivery to Redis Streams."""
from __future__ import annotations

import asyncio
import json
import logging
import os
from typing import Any

from redis.asyncio import Redis

from zyron_api.persistence.db_pool import connection

logger = logging.getLogger(__name__)
STREAM_KEY = "zyron:events"


async def claim_event(*, dispatcher_id: str, lease_seconds: int = 30) -> dict[str, Any] | None:
    if not dispatcher_id or len(dispatcher_id) > 128:
        raise ValueError("dispatcher_id must contain 1 to 128 characters")
    if not 5 <= lease_seconds <= 300:
        raise ValueError("lease_seconds must be between 5 and 300")
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                WITH candidate AS (
                    SELECT event_id
                    FROM outbox_events
                    WHERE published_at IS NULL
                      AND dead_lettered_at IS NULL
                      AND available_at <= NOW()
                      AND (locked_until IS NULL OR locked_until < NOW())
                    ORDER BY created_at
                    FOR UPDATE SKIP LOCKED
                    LIMIT 1
                )
                UPDATE outbox_events AS event
                SET locked_by = %s,
                    locked_until = NOW() + (%s * INTERVAL '1 second'),
                    attempts = attempts + 1
                FROM candidate
                WHERE event.event_id = candidate.event_id
                RETURNING event.event_id, event.aggregate_type, event.aggregate_id,
                          event.event_type, event.payload, event.attempts
                """,
                (dispatcher_id, lease_seconds),
            )
            row = await cursor.fetchone()
            return dict(row) if row else None


async def mark_published(*, event_id: str, dispatcher_id: str) -> bool:
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                UPDATE outbox_events
                SET published_at = NOW(), locked_by = NULL, locked_until = NULL,
                    last_error = NULL
                WHERE event_id = %s AND locked_by = %s AND published_at IS NULL
                """,
                (event_id, dispatcher_id),
            )
            return cursor.rowcount == 1


async def release_event(
    *, event_id: str, dispatcher_id: str, attempts: int, error_code: str
) -> bool:
    safe_code = "".join(c for c in error_code.upper() if c.isalnum() or c in "_-")[:80]
    if not safe_code:
        safe_code = "DELIVERY_ERROR"
    delay = min(900, 2 ** min(max(attempts, 1), 9))
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                UPDATE outbox_events
                SET locked_by = NULL, locked_until = NULL,
                    available_at = NOW() + (%s * INTERVAL '1 second'),
                    last_error = %s,
                    dead_lettered_at = CASE WHEN attempts >= 10 THEN NOW() ELSE NULL END
                WHERE event_id = %s AND locked_by = %s AND published_at IS NULL
                """,
                (delay, safe_code, event_id, dispatcher_id),
            )
            return cursor.rowcount == 1


async def dispatch_one(redis: Redis, *, dispatcher_id: str) -> bool:
    event = await claim_event(dispatcher_id=dispatcher_id)
    if event is None:
        return False
    event_id = str(event["event_id"])
    try:
        payload = event["payload"]
        if not isinstance(payload, str):
            payload = json.dumps(payload, separators=(",", ":"))
        await redis.xadd(
            STREAM_KEY,
            {
                "event_id": event_id,
                "aggregate_type": event["aggregate_type"],
                "aggregate_id": event["aggregate_id"],
                "event_type": event["event_type"],
                "payload": payload,
            },
            maxlen=100_000,
            approximate=True,
        )
    except Exception as exc:
        await release_event(
            event_id=event_id,
            dispatcher_id=dispatcher_id,
            attempts=int(event["attempts"]),
            error_code=type(exc).__name__,
        )
        logger.exception("Outbox event delivery failed: %s", event_id)
        return True
    await mark_published(event_id=event_id, dispatcher_id=dispatcher_id)
    return True


async def run_outbox_dispatcher() -> None:
    redis_url = os.getenv("REDIS_URL", "").strip()
    if not redis_url:
        raise RuntimeError("REDIS_URL is required for the outbox dispatcher")
    redis = Redis.from_url(redis_url, decode_responses=True, socket_connect_timeout=3)
    dispatcher_id = os.getenv("ZYRON_DISPATCHER_ID", "outbox-" + str(os.getpid()))[:128]
    try:
        while True:
            try:
                worked = await dispatch_one(redis, dispatcher_id=dispatcher_id)
                if not worked:
                    await asyncio.sleep(1)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Outbox dispatcher iteration failed")
                await asyncio.sleep(2)
    finally:
        await redis.aclose()
