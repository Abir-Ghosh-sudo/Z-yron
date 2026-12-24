"""Idempotent persistence for scope-planned scanner and agent tasks."""
from __future__ import annotations

import hashlib
import json
from typing import Any
from uuid import UUID

from zyron_api.persistence.db_pool import connection
from zyron_api.scans.planner import PlannedTask


def _task_key(scan_id: UUID, task: PlannedTask) -> str:
    payload = f"{scan_id}:{task.task_id}:{task.tool_id}:{task.target_origin}"
    return hashlib.sha256(payload.encode()).hexdigest()


async def persist_planned_task(*, scan_id: UUID, task: PlannedTask) -> None:
    """Insert a planned task once; never reset a previously completed task on replay."""
    key = _task_key(scan_id, task)
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                INSERT INTO scan_task_runs (
                    scan_id, task_id, task_kind, tool_id, target_origin,
                    technique_ids, status, result, idempotency_key
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s)
                ON CONFLICT (scan_id, idempotency_key) DO NOTHING
                """,
                (scan_id, task.task_id, task.kind, task.tool_id, task.target_origin,
                 list(task.technique_ids), task.status,
                 json.dumps({"reason": task.reason}), key),
            )


async def finish_planned_task(*, scan_id: UUID, task: PlannedTask,
                              status: str, result: dict[str, Any]) -> bool:
    if status not in {"completed", "unsupported", "approval_required", "failed"}:
        raise ValueError("Unsupported scanner task terminal state")
    key = _task_key(scan_id, task)
    encoded = json.dumps(result, sort_keys=True, separators=(",", ":"), allow_nan=False)
    if len(encoded.encode()) > 64_000:
        raise ValueError("Scanner task result exceeds 64 KB")
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                UPDATE scan_task_runs
                SET status = %s, result = %s::jsonb,
                    started_at = COALESCE(started_at, NOW()), finished_at = NOW()
                WHERE scan_id = %s AND idempotency_key = %s
                  AND status IN ('planned', 'running')
                """,
                (status, encoded, scan_id, key),
            )
            return cursor.rowcount == 1


async def list_scan_tasks(*, scan_id: UUID, requested_by: str) -> list[dict[str, Any]]:
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                SELECT t.task_id, t.task_kind, t.tool_id, t.target_origin,
                       t.technique_ids, t.status, t.result, t.started_at,
                       t.finished_at, t.created_at
                FROM scan_task_runs AS t
                JOIN scans AS s ON s.scan_id = t.scan_id
                WHERE t.scan_id = %s AND s.requested_by = %s
                ORDER BY t.created_at, t.target_origin, t.task_id
                """,
                (scan_id, requested_by),
            )
            return [dict(row) for row in await cursor.fetchall()]
