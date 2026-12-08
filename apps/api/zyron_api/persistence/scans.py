"""PostgreSQL repository for the assessment lifecycle (queue metadata only)."""
from __future__ import annotations

from typing import Any
from uuid import UUID

import psycopg
from psycopg.rows import dict_row

from zyron_api.persistence.postgres import _database_url


async def create_scan(*, scope_snapshot_id: str, requested_by: str) -> dict[str, Any]:
    query = """
        INSERT INTO scans (scope_snapshot_id, status, requested_by)
        VALUES (%s, 'queued', %s)
        RETURNING scan_id, scope_snapshot_id, status, requested_by, created_at,
                  started_at, finished_at, error_code
    """
    async with await psycopg.AsyncConnection.connect(_database_url(), row_factory=dict_row) as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (scope_snapshot_id, requested_by))
            row = await cursor.fetchone()
            return dict(row)


async def list_scans(*, requested_by: str, limit: int = 50) -> list[dict[str, Any]]:
    query = """
        SELECT scan_id, scope_snapshot_id, status, requested_by, created_at,
               started_at, finished_at, error_code
        FROM scans WHERE requested_by = %s
        ORDER BY created_at DESC LIMIT %s
    """
    async with await psycopg.AsyncConnection.connect(_database_url(), row_factory=dict_row) as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (requested_by, limit))
            return [dict(row) for row in await cursor.fetchall()]


async def get_scan(*, scan_id: UUID, requested_by: str) -> dict[str, Any] | None:
    query = """
        SELECT scan_id, scope_snapshot_id, status, requested_by, created_at,
               started_at, finished_at, error_code
        FROM scans WHERE scan_id = %s AND requested_by = %s
    """
    async with await psycopg.AsyncConnection.connect(_database_url(), row_factory=dict_row) as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (scan_id, requested_by))
            row = await cursor.fetchone()
            return dict(row) if row else None


async def cancel_queued_scan(*, scan_id: UUID, requested_by: str) -> dict[str, Any] | None:
    query = """
        UPDATE scans SET status = 'cancelled', finished_at = NOW()
        WHERE scan_id = %s AND requested_by = %s AND status = 'queued'
        RETURNING scan_id, scope_snapshot_id, status, requested_by, created_at,
                  started_at, finished_at, error_code
    """
    async with await psycopg.AsyncConnection.connect(_database_url(), row_factory=dict_row) as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (scan_id, requested_by))
            row = await cursor.fetchone()
            return dict(row) if row else None
