"""Owner-scoped Agent Hub task observability persistence."""
from __future__ import annotations

import json
from typing import Any
from uuid import UUID

from zyron_api.persistence.db_pool import connection


async def append_owner_task_event(
    *, task_id: UUID, owner_id: str, actor_type: str, event_type: str,
    message: str = "", metadata: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    encoded = json.dumps(metadata or {}, ensure_ascii=True, allow_nan=False)
    if len(encoded.encode("utf-8")) > 4096 or len(message) > 240:
        raise ValueError("Task event exceeds its size limit")
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute("DELETE FROM agent_task_events WHERE created_at < NOW() - INTERVAL '90 days'")
            await cursor.execute(
                """
                INSERT INTO agent_task_events
                    (task_id, owner_id, actor_type, event_type, message, metadata)
                SELECT t.task_id, t.owner_id, %s, %s, %s, %s::jsonb
                FROM agent_tasks AS t
                WHERE t.task_id = %s AND t.owner_id = %s
                RETURNING event_id, task_id, actor_type, event_type, message, metadata, created_at
                """,
                (actor_type, event_type, message, encoded, task_id, owner_id),
            )
            row = await cursor.fetchone()
            return dict(row) if row else None


async def append_agent_task_event(
    *, task_id: UUID, token_hash: str, event_type: str,
    message: str = "", metadata: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    encoded = json.dumps(metadata or {}, ensure_ascii=True, allow_nan=False)
    if len(encoded.encode("utf-8")) > 4096 or len(message) > 240:
        raise ValueError("Task event exceeds its size limit")
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute("DELETE FROM agent_task_events WHERE created_at < NOW() - INTERVAL '90 days'")
            await cursor.execute(
                """
                INSERT INTO agent_task_events
                    (task_id, owner_id, actor_type, event_type, message, metadata)
                SELECT t.task_id, t.owner_id, 'agent', %s, %s, %s::jsonb
                FROM agent_tasks AS t
                JOIN agent_connections AS c
                  ON c.agent_connection_id = t.agent_connection_id
                WHERE t.task_id = %s AND c.token_hash = %s
                  AND c.status != 'revoked' AND t.status = 'running'
                  AND t.lease_until >= NOW()
                RETURNING event_id, task_id, actor_type, event_type, message, metadata, created_at
                """,
                (event_type, message, encoded, task_id, token_hash),
            )
            row = await cursor.fetchone()
            return dict(row) if row else None


async def list_owner_task_events(
    *, task_id: UUID, owner_id: str, after_event_id: int = 0, limit: int = 100,
) -> list[dict[str, Any]]:
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                SELECT e.event_id, e.task_id, e.actor_type, e.event_type,
                       e.message, e.metadata, e.created_at
                FROM agent_task_events AS e
                JOIN agent_tasks AS t ON t.task_id = e.task_id
                WHERE e.task_id = %s AND e.owner_id = %s
                  AND t.owner_id = %s AND e.event_id > %s
                ORDER BY e.event_id ASC LIMIT %s
                """,
                (task_id, owner_id, owner_id, after_event_id, limit),
            )
            return [dict(row) for row in await cursor.fetchall()]


async def list_owner_agent_tasks(*, owner_id: str, limit: int = 50) -> list[dict[str, Any]]:
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                SELECT t.task_id, t.agent_connection_id, c.display_name AS agent_name,
                       c.status AS connection_status, c.last_seen_at,
                       t.scope_snapshot_id, t.objective, t.required_capabilities,
                       t.status, t.attempt, t.max_attempts, t.lease_until,
                       t.error_code, t.created_at, t.updated_at, t.completed_at,
                       t.execution_metadata
                FROM agent_tasks AS t
                JOIN agent_connections AS c
                  ON c.agent_connection_id = t.agent_connection_id
                WHERE t.owner_id = %s
                ORDER BY t.created_at DESC LIMIT %s
                """,
                (owner_id, limit),
            )
            return [dict(row) for row in await cursor.fetchall()]
