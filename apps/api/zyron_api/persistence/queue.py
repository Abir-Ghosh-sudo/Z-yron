"""Lease-based PostgreSQL scan queue using row locks and fencing ownership."""
from __future__ import annotations

from datetime import timedelta
from typing import Any
from uuid import UUID

from zyron_api.persistence.db_pool import connection


async def claim_next_scan(*, worker_id: str, lease_seconds: int = 60) -> dict[str, Any] | None:
    if not worker_id or len(worker_id) > 128:
        raise ValueError("worker_id must contain 1 to 128 characters")
    if not 5 <= lease_seconds <= 900:
        raise ValueError("lease_seconds must be between 5 and 900")
    query = """
        WITH exhausted AS (
            UPDATE scans
            SET status = 'failed',
                finished_at = NOW(),
                lease_owner = NULL,
                lease_expires_at = NULL,
                heartbeat_at = NOW(),
                error_code = 'MAX_ATTEMPTS_EXCEEDED',
                last_error = 'MAX_ATTEMPTS_EXCEEDED'
            WHERE status IN ('planning', 'running', 'validating')
              AND lease_expires_at <= NOW()
              AND attempt_count >= max_attempts
            RETURNING scan_id
        ),
        candidate AS (
            SELECT scan_id
            FROM scans
            WHERE (
                status = 'queued' AND available_at <= NOW()
                  AND attempt_count < max_attempts
            ) OR (
                status IN ('planning', 'running', 'validating')
                AND lease_expires_at < NOW()
                AND attempt_count < max_attempts
            )
            ORDER BY available_at, created_at
            FOR UPDATE SKIP LOCKED
            LIMIT 1
        )
        UPDATE scans AS s
        SET status = 'planning',
            attempt_count = s.attempt_count + 1,
            lease_owner = %s,
            lease_expires_at = NOW() + (%s * INTERVAL '1 second'),
            heartbeat_at = NOW(),
            started_at = COALESCE(s.started_at, NOW()),
            error_code = NULL
        FROM candidate
        WHERE s.scan_id = candidate.scan_id
        RETURNING s.scan_id, s.scope_snapshot_id, s.status, s.requested_by,
                  s.created_at, s.started_at, s.finished_at, s.error_code,
                  s.attempt_count, s.max_attempts, s.lease_owner, s.lease_expires_at
    """
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (worker_id, lease_seconds))
            row = await cursor.fetchone()
            return dict(row) if row else None


async def renew_scan_lease(*, scan_id: UUID, worker_id: str, lease_seconds: int = 60) -> bool:
    if not 5 <= lease_seconds <= 900:
        raise ValueError("lease_seconds must be between 5 and 900")
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                UPDATE scans SET heartbeat_at = NOW(),
                    lease_expires_at = NOW() + (%s * INTERVAL '1 second')
                WHERE scan_id = %s AND lease_owner = %s
                  AND status IN ('planning', 'running', 'validating')
                  AND lease_expires_at > NOW()
                """,
                (lease_seconds, scan_id, worker_id),
            )
            return cursor.rowcount == 1


async def set_scan_stage(*, scan_id: UUID, worker_id: str, stage: str) -> bool:
    if stage not in {"running", "validating"}:
        raise ValueError("Unsupported scan stage")
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                UPDATE scans SET status = %s, heartbeat_at = NOW()
                WHERE scan_id = %s AND lease_owner = %s
                  AND lease_expires_at > NOW()
                  AND status IN ('planning', 'running')
                """,
                (stage, scan_id, worker_id),
            )
            return cursor.rowcount == 1


async def finish_scan(*, scan_id: UUID, worker_id: str) -> bool:
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                UPDATE scans SET status = 'completed', finished_at = NOW(),
                    lease_owner = NULL, lease_expires_at = NULL, heartbeat_at = NOW(),
                    error_code = NULL
                WHERE scan_id = %s AND lease_owner = %s
                  AND lease_expires_at > NOW()
                  AND status IN ('planning', 'running', 'validating')
                """,
                (scan_id, worker_id),
            )
            return cursor.rowcount == 1


async def fail_scan(
    *, scan_id: UUID, worker_id: str, error_code: str, retry_delay_seconds: int = 30
) -> bool:
    safe_code = "".join(char for char in error_code.upper() if char.isalnum() or char in "_-")[:80]
    if not safe_code:
        safe_code = "WORKER_ERROR"
    if not 1 <= retry_delay_seconds <= 3600:
        raise ValueError("retry_delay_seconds must be between 1 and 3600")
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                UPDATE scans SET
                    status = CASE WHEN attempt_count < max_attempts THEN 'queued' ELSE 'failed' END,
                    available_at = CASE WHEN attempt_count < max_attempts
                        THEN NOW() + (%s * INTERVAL '1 second') ELSE available_at END,
                    finished_at = CASE WHEN attempt_count < max_attempts THEN NULL ELSE NOW() END,
                    lease_owner = NULL, lease_expires_at = NULL, heartbeat_at = NOW(),
                    error_code = %s, last_error = %s
                WHERE scan_id = %s AND lease_owner = %s
                  AND lease_expires_at > NOW()
                  AND status IN ('planning', 'running', 'validating')
                """,
                (retry_delay_seconds, safe_code, safe_code, scan_id, worker_id),
            )
            return cursor.rowcount == 1
