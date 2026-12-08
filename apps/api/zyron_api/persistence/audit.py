"""Append-only audit event persistence with deliberately minimal metadata."""
from __future__ import annotations

import json
from typing import Any

import psycopg

from zyron_api.persistence.postgres import _database_url


async def record_audit_event(
    *,
    actor_id: str,
    action: str,
    resource_type: str,
    resource_id: str,
    outcome: str,
    details: dict[str, Any] | None = None,
) -> None:
    """Persist a sanitized security event; callers must never pass credentials/tokens."""
    if outcome not in {"allowed", "denied", "completed", "failed"}:
        raise ValueError("Unsupported audit outcome")
    query = """
        INSERT INTO audit_events (
            actor_id, action, resource_type, resource_id, outcome, details
        ) VALUES (%s, %s, %s, %s, %s, %s::jsonb)
    """
    async with await psycopg.AsyncConnection.connect(_database_url()) as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                query,
                (
                    actor_id[:200],
                    action[:100],
                    resource_type[:100],
                    resource_id[:200],
                    outcome,
                    json.dumps(details or {}),
                ),
            )
