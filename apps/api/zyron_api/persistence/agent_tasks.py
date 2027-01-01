"""Durable task queue for connected user-owned agents."""
from __future__ import annotations

import json
from typing import Any
from uuid import UUID

from zyron_api.persistence.db_pool import connection

_TASK_COLUMNS = """
task_id, owner_id, agent_connection_id, scope_snapshot_id, scan_id, objective,
required_capabilities, status, attempt, max_attempts, lease_until,
output_json, error_code, created_at, updated_at, completed_at,
session_id, provider_session_id, execution_metadata
"""
_TASK_RETURNING_COLUMNS = """
t.task_id, t.owner_id, t.agent_connection_id, t.scope_snapshot_id, t.scan_id, t.objective,
t.required_capabilities, t.status, t.attempt, t.max_attempts, t.lease_until,
t.output_json, t.error_code, t.created_at, t.updated_at, t.completed_at,
t.session_id, t.provider_session_id, t.execution_metadata
"""


async def create_agent_task(
    *, owner_id: str, connection_id: UUID, scope_snapshot_id: str,
    objective: str, required_capabilities: list[str], max_attempts: int = 2,
    scan_id: UUID | None = None,
) -> dict[str, Any] | None:
    query = f"""
        INSERT INTO agent_tasks (
            owner_id, agent_connection_id, scope_snapshot_id, scan_id, objective,
            required_capabilities, max_attempts
        )
        SELECT %s, c.agent_connection_id, %s, %s::uuid, %s, %s::jsonb, %s
        FROM agent_connections AS c
        WHERE c.agent_connection_id = %s AND c.owner_id = %s AND c.status = 'active'
          AND NOT EXISTS (
              SELECT 1 FROM jsonb_array_elements_text(%s::jsonb) AS required(capability)
              WHERE NOT (c.capabilities ? required.capability)
          )
          AND (
              %s::uuid IS NULL OR EXISTS (
                  SELECT 1 FROM scans AS s
                  WHERE s.scan_id = %s::uuid AND s.requested_by = %s
                    AND s.scope_snapshot_id = %s
              )
          )
        RETURNING {_TASK_COLUMNS}
    """
    encoded = json.dumps(required_capabilities)
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (
                owner_id, scope_snapshot_id, scan_id, objective, encoded, max_attempts,
                connection_id, owner_id, encoded, scan_id, scan_id, owner_id, scope_snapshot_id,
            ))
            row = await cursor.fetchone()
            return dict(row) if row else None


async def claim_agent_task(*, token_hash: str, lease_seconds: int = 960) -> dict[str, Any] | None:
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                UPDATE agent_tasks AS t
                SET status = 'failed', error_code = 'AGENT_LEASE_EXHAUSTED',
                    lease_until = NULL, updated_at = NOW(), completed_at = NOW()
                FROM agent_connections AS c
                WHERE t.agent_connection_id = c.agent_connection_id
                  AND c.token_hash = %s AND c.status != 'revoked'
                  AND t.status = 'running' AND t.lease_until < NOW()
                  AND t.attempt >= t.max_attempts
                """,
                (token_hash,),
            )
            await cursor.execute(
                "UPDATE agent_connections SET last_seen_at = NOW(), status = 'active' "
                "WHERE token_hash = %s AND status != 'revoked'",
                (token_hash,),
            )
            query = f"""
                WITH candidate AS (
                    SELECT t.task_id
                    FROM agent_tasks AS t
                    JOIN agent_connections AS c
                      ON c.agent_connection_id = t.agent_connection_id
                    WHERE c.token_hash = %s AND c.status != 'revoked'
                      AND (
                          t.status = 'pending'
                          OR (
                              t.status = 'running' AND t.lease_until < NOW()
                              AND t.attempt < t.max_attempts
                          )
                      )
                    ORDER BY t.created_at
                    LIMIT 1
                    FOR UPDATE OF t, c SKIP LOCKED
                )
                UPDATE agent_tasks AS t
                SET status = 'running', attempt = t.attempt + 1,
                    lease_until = NOW() + (%s * INTERVAL '1 second'),
                    updated_at = NOW(), error_code = NULL
                FROM candidate
                WHERE t.task_id = candidate.task_id
                RETURNING {_TASK_RETURNING_COLUMNS}
            """
            await cursor.execute(query, (token_hash, lease_seconds))
            row = await cursor.fetchone()
            return dict(row) if row else None


async def complete_agent_task(
    *, token_hash: str, task_id: UUID, output: dict[str, Any] | None, error_code: str | None,
    provider_session_id: str | None = None,
    execution_metadata: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    query = f"""
        UPDATE agent_tasks AS t
        SET status = CASE WHEN %s::text IS NULL THEN 'succeeded' ELSE 'failed' END,
            output_json = %s::jsonb, error_code = %s,
            provider_session_id = COALESCE(%s, provider_session_id),
            execution_metadata = %s::jsonb,
            lease_until = NULL, updated_at = NOW(), completed_at = NOW()
        FROM agent_connections AS c
        WHERE t.agent_connection_id = c.agent_connection_id
          AND c.token_hash = %s AND c.status != 'revoked'
          AND t.task_id = %s AND t.status = 'running'
          AND t.lease_until >= NOW()
        RETURNING {_TASK_RETURNING_COLUMNS}
    """
    encoded = json.dumps(output, ensure_ascii=True, allow_nan=False) if output is not None else None
    metadata_json = json.dumps(execution_metadata or {}, ensure_ascii=True, allow_nan=False)
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (
                error_code, encoded, error_code, provider_session_id, metadata_json, token_hash, task_id,
            ))
            row = await cursor.fetchone()
            return dict(row) if row else None


async def get_agent_task(*, task_id: UUID, owner_id: str) -> dict[str, Any] | None:
    query = f"SELECT {_TASK_COLUMNS} FROM agent_tasks WHERE task_id = %s AND owner_id = %s"
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (task_id, owner_id))
            row = await cursor.fetchone()
            return dict(row) if row else None


async def cancel_agent_task(*, task_id: UUID, owner_id: str) -> dict[str, Any] | None:
    query = f"""
        UPDATE agent_tasks SET status = 'cancelled', lease_until = NULL,
            updated_at = NOW(), completed_at = NOW()
        WHERE task_id = %s AND owner_id = %s AND status IN ('pending', 'running')
        RETURNING {_TASK_COLUMNS}
    """
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (task_id, owner_id))
            row = await cursor.fetchone()
            return dict(row) if row else None


async def retry_agent_task(*, task_id: UUID, owner_id: str) -> dict[str, Any] | None:
    """Requeue an explicitly retried failed task only while its agent is active."""
    query = f"""
        UPDATE agent_tasks AS t
        SET status = 'pending', lease_until = NULL, error_code = NULL,
            completed_at = NULL, updated_at = NOW()
        FROM agent_connections AS c
        WHERE t.agent_connection_id = c.agent_connection_id
          AND t.task_id = %s AND t.owner_id = %s
          AND t.status = 'failed' AND t.attempt < t.max_attempts
          AND c.owner_id = t.owner_id AND c.status = 'active'
        RETURNING {_TASK_RETURNING_COLUMNS}
    """
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (task_id, owner_id))
            row = await cursor.fetchone()
            return dict(row) if row else None
