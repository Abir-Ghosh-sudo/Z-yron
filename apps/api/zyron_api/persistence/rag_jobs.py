"""Durable PostgreSQL queue for uploaded knowledge documents."""
from __future__ import annotations

from typing import Any
from uuid import UUID

from zyron_api.persistence.db_pool import connection


async def enqueue_ingestion(
    *, owner_id: str, project_id: UUID | None, filename: str,
    source_type: str, file_bytes: bytes,
) -> dict[str, Any]:
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                INSERT INTO knowledge_ingestion_jobs
                    (owner_id, project_id, filename, source_type, file_bytes)
                VALUES (%s, %s, %s, %s, %s)
                RETURNING job_id, status, created_at
                """,
                (owner_id, project_id, filename, source_type, file_bytes),
            )
            return dict(await cursor.fetchone())


async def get_ingestion_job(*, owner_id: str, job_id: UUID) -> dict[str, Any] | None:
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                SELECT job_id, filename, status, attempts, document_id,
                       error_code, created_at, updated_at
                FROM knowledge_ingestion_jobs
                WHERE owner_id = %s AND job_id = %s
                """,
                (owner_id, job_id),
            )
            row = await cursor.fetchone()
            return dict(row) if row else None


async def claim_ingestion_job(*, worker_id: str) -> dict[str, Any] | None:
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                UPDATE knowledge_ingestion_jobs
                SET status = 'failed', file_bytes = NULL, locked_by = NULL,
                    locked_at = NULL, error_code = 'WORKER_LEASE_EXHAUSTED',
                    updated_at = NOW()
                WHERE status = 'processing'
                  AND locked_at < NOW() - INTERVAL '5 minutes'
                  AND attempts >= max_attempts
                """
            )
            await cursor.execute(
                """
                WITH candidate AS (
                    SELECT job_id
                    FROM knowledge_ingestion_jobs
                    WHERE (
                        status = 'queued' AND available_at <= NOW()
                    ) OR (
                        status = 'processing' AND locked_at < NOW() - INTERVAL '5 minutes'
                        AND attempts < max_attempts
                    )
                    ORDER BY created_at
                    FOR UPDATE SKIP LOCKED
                    LIMIT 1
                )
                UPDATE knowledge_ingestion_jobs AS job
                SET status = 'processing', locked_by = %s, locked_at = NOW(),
                    attempts = attempts + 1, updated_at = NOW(), error_code = NULL
                FROM candidate
                WHERE job.job_id = candidate.job_id
                RETURNING job.*
                """,
                (worker_id,),
            )
            row = await cursor.fetchone()
            return dict(row) if row else None


async def renew_ingestion_job_lease(*, job_id: UUID, worker_id: str) -> bool:
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                UPDATE knowledge_ingestion_jobs
                SET locked_at = NOW(), updated_at = NOW()
                WHERE job_id = %s AND status = 'processing' AND locked_by = %s
                """,
                (job_id, worker_id),
            )
            return cursor.rowcount == 1


async def complete_ingestion_job(
    *, job_id: UUID, worker_id: str, document_id: UUID,
) -> bool:
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                UPDATE knowledge_ingestion_jobs
                SET status = 'completed', document_id = %s, file_bytes = NULL,
                    locked_by = NULL, locked_at = NULL, error_code = NULL, updated_at = NOW()
                WHERE job_id = %s AND status = 'processing' AND locked_by = %s
                """,
                (document_id, job_id, worker_id),
            )
            return cursor.rowcount == 1


async def fail_ingestion_job(
    *, job_id: UUID, worker_id: str, attempts: int,
    max_attempts: int, error_code: str,
) -> bool:
    retry = attempts < max_attempts
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                UPDATE knowledge_ingestion_jobs
                SET status = %s,
                    available_at = CASE WHEN %s THEN NOW() + INTERVAL '30 seconds' ELSE available_at END,
                    file_bytes = CASE WHEN %s THEN file_bytes ELSE NULL END,
                    locked_by = NULL, locked_at = NULL, error_code = %s, updated_at = NOW()
                WHERE job_id = %s AND status = 'processing' AND locked_by = %s
                """,
                (
                    "queued" if retry else "failed", retry, retry,
                    error_code[:80], job_id, worker_id,
                ),
            )
            return cursor.rowcount == 1
