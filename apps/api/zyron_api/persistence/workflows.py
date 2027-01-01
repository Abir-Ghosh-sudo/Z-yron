"""Durable owner-scoped workflow checkpoints and agent-to-agent messages."""
from __future__ import annotations

import json
from typing import Any
from uuid import UUID

from zyron_api.persistence.db_pool import connection


def _json_object(value: dict[str, Any], *, limit: int = 1_048_576) -> str:
    if not isinstance(value, dict):
        raise ValueError("workflow state must be a JSON object")
    encoded = json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
    if len(encoded.encode("utf-8")) > limit:
        raise ValueError("workflow state exceeds size limit")
    return encoded


async def create_workflow_checkpoint(
    *, workflow_id: UUID, owner_id: str, scope_snapshot_id: str,
    plan: dict[str, Any], state: dict[str, Any], status: str = "pending",
) -> None:
    """Create initial checkpoint and event atomically."""
    if status not in {"pending", "running", "waiting_approval"}:
        raise ValueError("invalid initial workflow status")
    async with connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """INSERT INTO agent_workflows
                (workflow_id, owner_id, scope_snapshot_id, status, plan_json, state_json, lease_until)
                VALUES (%s,%s,%s,%s,%s::jsonb,%s::jsonb,
                        CASE WHEN %s = 'running' THEN NOW() + INTERVAL '60 seconds' ELSE NULL END)""",
                (workflow_id, owner_id, scope_snapshot_id,
                 status, _json_object(plan), _json_object(state), status),
            )
            await cur.execute(
                """INSERT INTO agent_workflow_events
                (workflow_id, owner_id, event_type, payload)
                VALUES (%s,%s,'workflow.created',%s::jsonb)""",
                (workflow_id, owner_id, json.dumps({"status": status})),
            )


async def save_workflow_checkpoint(
    *, workflow_id: UUID, owner_id: str, expected_version: int,
    state: dict[str, Any], status: str,
) -> int:
    """Compare-and-swap checkpoint; stale workers cannot overwrite newer state."""
    allowed = {"pending", "running", "waiting_approval", "completed", "partial", "failed", "cancelled"}
    if status not in allowed:
        raise ValueError("invalid workflow status")
    async with connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """UPDATE agent_workflows
                   SET state_json=%s::jsonb, status=%s, version=version+1,
                       updated_at=NOW(),
                       completed_at=CASE WHEN %s IN ('completed','partial','failed','cancelled')
                                         THEN NOW() ELSE NULL END,
                       lease_until=CASE WHEN %s IN ('completed','partial','failed','cancelled')
                                        THEN NULL ELSE lease_until END
                 WHERE workflow_id=%s AND owner_id=%s AND version=%s
                   AND status NOT IN ('completed','partial','failed','cancelled')
                 RETURNING version""",
                (_json_object(state), status, status, status, workflow_id, owner_id, expected_version),
            )
            row = await cur.fetchone()
            if row is None:
                raise RuntimeError("WORKFLOW_CHECKPOINT_CONFLICT_OR_NOT_FOUND")
            version = int(row["version"])
            await cur.execute(
                """INSERT INTO agent_workflow_events
                   (workflow_id, owner_id, event_type, payload)
                   VALUES (%s,%s,'workflow.checkpoint',%s::jsonb)""",
                (workflow_id, owner_id,
                 json.dumps({"version": version, "status": status})),
            )
            return version


async def load_workflow_checkpoint(
    *, workflow_id: UUID, owner_id: str,
) -> dict[str, Any] | None:
    """Read a workflow only for its owner."""
    async with connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """SELECT workflow_id, scope_snapshot_id, status, plan_json,
                          state_json, version, lease_until, updated_at
                     FROM agent_workflows
                    WHERE workflow_id=%s AND owner_id=%s""",
                (workflow_id, owner_id),
            )
            row = await cur.fetchone()
            return dict(row) if row is not None else None


async def claim_recoverable_workflows(
    *, limit: int = 20, lease_seconds: int = 60, owner_id: str | None = None,
) -> list[dict[str, Any]]:
    """Claim stale in-flight workflows with SKIP LOCKED to prevent double recovery."""
    if not 1 <= limit <= 100 or not 5 <= lease_seconds <= 900:
        raise ValueError("invalid workflow recovery lease bounds")
    async with connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """WITH candidates AS (
                       SELECT workflow_id FROM agent_workflows
                        WHERE status IN ('pending','running')
                          AND (lease_until IS NULL OR lease_until < NOW())
                          AND (%s::text IS NULL OR owner_id = %s)
                        ORDER BY updated_at
                        LIMIT %s FOR UPDATE SKIP LOCKED
                   )
                   UPDATE agent_workflows AS workflow
                      SET lease_until=NOW() + (%s * INTERVAL '1 second'),
                          updated_at=NOW(), version=version+1
                     FROM candidates
                    WHERE workflow.workflow_id=candidates.workflow_id
                   RETURNING workflow.workflow_id, workflow.owner_id,
                             workflow.scope_snapshot_id, workflow.status,
                             workflow.plan_json, workflow.state_json, workflow.version""",
                (owner_id, owner_id, limit, lease_seconds),
            )
            return [dict(row) for row in await cur.fetchall()]


async def renew_workflow_lease(
    *, workflow_id: UUID, owner_id: str, expected_version: int, lease_seconds: int = 60,
) -> bool:
    """Renew an active workflow lease without changing its checkpoint version."""
    if not 5 <= lease_seconds <= 900:
        raise ValueError("workflow lease must be between 5 and 900 seconds")
    async with connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """UPDATE agent_workflows
                      SET lease_until=NOW() + (%s * INTERVAL '1 second'),
                          updated_at=NOW()
                    WHERE workflow_id=%s AND owner_id=%s AND version=%s
                      AND status IN ('pending','running')
                    RETURNING workflow_id""",
                (lease_seconds, workflow_id, owner_id, expected_version),
            )
            return await cur.fetchone() is not None


async def append_agent_message(
    *, workflow_id: UUID, owner_id: str, sender_task_id: str,
    recipient_task_id: str | None, message_type: str, payload: dict[str, Any],
) -> UUID:
    """Append a bounded, owner-scoped coordination message; never execute its contents."""
    if message_type not in {"finding", "evidence", "dependency", "status", "question", "answer"}:
        raise ValueError("unsupported agent message type")
    if not sender_task_id or len(sender_task_id) > 100:
        raise ValueError("invalid sender task ID")
    if recipient_task_id is not None and (not recipient_task_id or len(recipient_task_id) > 100):
        raise ValueError("invalid recipient task ID")
    async with connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """INSERT INTO agent_messages
                   (workflow_id, owner_id, sender_task_id, recipient_task_id, message_type, payload)
                   SELECT %s,%s,%s,%s,%s,%s::jsonb
                    WHERE EXISTS (
                        SELECT 1 FROM agent_workflows AS workflow
                         WHERE workflow.workflow_id=%s AND workflow.owner_id=%s
                           AND EXISTS (
                               SELECT 1 FROM jsonb_array_elements(workflow.plan_json->'tasks') AS task
                                WHERE task->>'task_id'=%s
                           )
                           AND (
                               %s IS NULL OR EXISTS (
                                   SELECT 1 FROM jsonb_array_elements(workflow.plan_json->'tasks') AS task
                                    WHERE task->>'task_id'=%s
                               )
                           )
                    )
                   RETURNING message_id""",
                (workflow_id, owner_id, sender_task_id, recipient_task_id,
                 message_type, _json_object(payload, limit=16_384), workflow_id, owner_id,
                 sender_task_id, recipient_task_id, recipient_task_id),
            )
            row = await cur.fetchone()
            if row is None:
                raise RuntimeError("WORKFLOW_NOT_FOUND")
            return row["message_id"]

async def append_workflow_events(
    *, workflow_id: UUID, owner_id: str, events: list[dict[str, Any]],
) -> int:
    """Persist a bounded batch of workflow lifecycle events for the owning user."""
    if not 1 <= len(events) <= 500:
        raise ValueError("workflow event batch must contain 1 to 500 events")
    normalized: list[tuple[str, str]] = []
    for event in events:
        if not isinstance(event, dict):
            raise ValueError("workflow events must be objects")
        event_type = event.get("event")
        if not isinstance(event_type, str) or not 1 <= len(event_type) <= 80:
            raise ValueError("workflow event type is invalid")
        payload = {key: value for key, value in event.items() if key != "event"}
        normalized.append((event_type, _json_object(payload, limit=16_384)))
    async with connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """SELECT 1 FROM agent_workflows
                    WHERE workflow_id=%s AND owner_id=%s FOR UPDATE""",
                (workflow_id, owner_id),
            )
            if await cur.fetchone() is None:
                raise RuntimeError("WORKFLOW_NOT_FOUND")
            await cur.executemany(
                """INSERT INTO agent_workflow_events
                   (workflow_id, owner_id, event_type, payload)
                   VALUES (%s,%s,%s,%s::jsonb)""",
                [
                    (workflow_id, owner_id, event_type, payload)
                    for event_type, payload in normalized
                ],
            )
    return len(normalized)

async def checkpoint_workflow_progress(
    *,
    workflow_id: UUID,
    owner_id: str,
    expected_version: int,
    state: dict[str, Any],
    events: list[dict[str, Any]],
) -> int:
    """Atomically persist a workflow snapshot and its newest lifecycle events."""
    if not 0 <= len(events) <= 20:
        raise ValueError("workflow progress batch must contain at most 20 events")
    normalized: list[tuple[str, str]] = []
    for event in events:
        if not isinstance(event, dict):
            raise ValueError("workflow events must be objects")
        event_type = event.get("event")
        if not isinstance(event_type, str) or not 1 <= len(event_type) <= 80:
            raise ValueError("workflow event type is invalid")
        payload = {key: value for key, value in event.items() if key != "event"}
        normalized.append((event_type, _json_object(payload, limit=16_384)))

    async with connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """UPDATE agent_workflows
                      SET state_json=%s::jsonb, version=version+1, updated_at=NOW(),
                       lease_until=NOW() + INTERVAL '60 seconds'
                    WHERE workflow_id=%s AND owner_id=%s AND version=%s
                      AND status IN ('pending','running')
                    RETURNING version""",
                (_json_object(state), workflow_id, owner_id, expected_version),
            )
            row = await cur.fetchone()
            if row is None:
                raise RuntimeError("WORKFLOW_CHECKPOINT_CONFLICT_OR_NOT_FOUND")
            version = int(row["version"])
            if normalized:
                await cur.executemany(
                    """INSERT INTO agent_workflow_events
                       (workflow_id, owner_id, event_type, payload)
                       VALUES (%s,%s,%s,%s::jsonb)""",
                    [
                        (workflow_id, owner_id, event_type, payload)
                        for event_type, payload in normalized
                    ],
                )
            return version

async def list_agent_messages(
    *, workflow_id: UUID, owner_id: str, limit: int = 100,
) -> list[dict[str, Any]]:
    """Read an ordered, bounded coordination transcript for its workflow owner."""
    if not 1 <= limit <= 500:
        raise ValueError("message limit must be between 1 and 500")
    async with connection() as conn:
        async with conn.cursor() as cur:
            await cur.execute(
                """SELECT message_id, sender_task_id, recipient_task_id,
                          message_type, payload, created_at
                     FROM agent_messages
                    WHERE workflow_id=%s AND owner_id=%s
                    ORDER BY created_at, message_id
                    LIMIT %s""",
                (workflow_id, owner_id, limit),
            )
            return [dict(row) for row in await cur.fetchall()]
