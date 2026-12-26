"""Owner-checked PostgreSQL scan lifecycle repository with transactional outbox events."""
from __future__ import annotations

import json
from typing import Any
from uuid import UUID

from zyron_api.persistence.db_pool import connection
from zyron_api.persistence.outbox import enqueue_event


async def create_scan(*, scope_snapshot_id: str, requested_by: str) -> dict[str, Any] | None:
    """Queue only a currently valid scope owned by the requesting principal."""
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                INSERT INTO scans (scope_snapshot_id, status, requested_by)
                SELECT snapshot.snapshot_id, 'queued', %s
                FROM scope_snapshots AS snapshot
                JOIN authorization_records AS authz
                  ON authz.authorization_ref = snapshot.authorization_ref
                JOIN projects AS project
                  ON project.project_id = snapshot.project_id
                WHERE snapshot.snapshot_id = %s
                  AND snapshot.owner_id = %s
                  AND snapshot.project_id IS NOT NULL
                  AND snapshot.valid_until > NOW()
                  AND authz.confirmed IS TRUE
                  AND authz.valid_until > NOW()
                  AND authz.authorized_by = snapshot.authorized_by
                  AND authz.valid_until = snapshot.valid_until
                  AND project.owner_id = snapshot.owner_id
                  AND project.ownership_status = 'verified'
                  AND project.authorization_status = 'attested'
                  AND project.authorization_ref = snapshot.authorization_ref
                  AND project.authorized_by = snapshot.authorized_by
                  AND project.authorization_valid_until = snapshot.valid_until
                  AND NOT EXISTS (
                      SELECT 1
                      FROM jsonb_array_elements(snapshot.snapshot_json -> 'targets') AS requested(target)
                      WHERE NOT EXISTS (
                          SELECT 1
                          FROM jsonb_array_elements(project.targets) AS registered(target)
                          WHERE registered.target ->> 'origin' = requested.target ->> 'origin'
                            AND (
                                COALESCE((requested.target ->> 'allow_subdomains')::BOOLEAN, FALSE) IS FALSE
                                OR COALESCE((registered.target ->> 'allow_subdomains')::BOOLEAN, FALSE) IS TRUE
                            )
                      )
                  )
                  AND snapshot.snapshot_json ->> 'owner_id' = snapshot.owner_id
                  AND snapshot.snapshot_json ->> 'project_id' = snapshot.project_id::TEXT
                  AND snapshot.snapshot_json -> 'authorization' ->> 'authorization_ref' = snapshot.authorization_ref
                  AND snapshot.snapshot_json -> 'authorization' ->> 'authorized_by' = snapshot.authorized_by
                  AND NULLIF(snapshot.snapshot_json -> 'authorization' ->> 'valid_until', '')::timestamptz = snapshot.valid_until
                RETURNING scan_id, scope_snapshot_id, status, requested_by, created_at,
                          started_at, finished_at, error_code
                """,
                (requested_by, scope_snapshot_id, requested_by),
            )
            row = await cursor.fetchone()
            if row is None:
                return None
            await cursor.execute(
                """
                INSERT INTO audit_events (
                    actor_id, action, resource_type, resource_id, outcome, details
                ) VALUES (%s, 'scan.enqueue', 'scan', %s, 'completed', %s::jsonb)
                """,
                (
                    requested_by[:200],
                    str(row["scan_id"]),
                    json.dumps({"scope_snapshot_id": scope_snapshot_id, "status": "queued"}),
                ),
            )
            await enqueue_event(
                cursor,
                aggregate_type="scan",
                aggregate_id=str(row["scan_id"]),
                event_type="scan.queued",
                payload={
                    "scan_id": str(row["scan_id"]),
                    "scope_snapshot_id": scope_snapshot_id,
                    "requested_by": requested_by,
                },
            )
            return dict(row)


async def list_scans(*, requested_by: str, limit: int = 50) -> list[dict[str, Any]]:
    if not 1 <= limit <= 100:
        raise ValueError("limit must be between 1 and 100")
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                SELECT scan_id, scope_snapshot_id, status, requested_by, created_at,
                       started_at, finished_at, error_code
                FROM scans WHERE requested_by = %s
                ORDER BY created_at DESC LIMIT %s
                """,
                (requested_by, limit),
            )
            return [dict(row) for row in await cursor.fetchall()]


async def get_scan(*, scan_id: UUID, requested_by: str) -> dict[str, Any] | None:
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                SELECT scan_id, scope_snapshot_id, status, requested_by, created_at,
                       started_at, finished_at, error_code
                FROM scans WHERE scan_id = %s AND requested_by = %s
                """,
                (scan_id, requested_by),
            )
            row = await cursor.fetchone()
            return dict(row) if row else None


async def cancel_queued_scan(
    *, scan_id: UUID, requested_by: str
) -> dict[str, Any] | None:
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                UPDATE scans SET status = 'cancelled', finished_at = NOW()
                WHERE scan_id = %s AND requested_by = %s AND status = 'queued'
                RETURNING scan_id, scope_snapshot_id, status, requested_by, created_at,
                          started_at, finished_at, error_code
                """,
                (scan_id, requested_by),
            )
            row = await cursor.fetchone()
            if row is None:
                return None
            await cursor.execute(
                """
                INSERT INTO audit_events (
                    actor_id, action, resource_type, resource_id, outcome, details
                ) VALUES (%s, 'scan.cancel', 'scan', %s, 'completed', %s::jsonb)
                """,
                (
                    requested_by[:200],
                    str(scan_id),
                    json.dumps({"status": "cancelled"}),
                ),
            )
            await enqueue_event(
                cursor,
                aggregate_type="scan",
                aggregate_id=str(scan_id),
                event_type="scan.cancelled",
                payload={"scan_id": str(scan_id), "requested_by": requested_by},
            )
            return dict(row)
