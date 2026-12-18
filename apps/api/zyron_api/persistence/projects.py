"""Owner-isolated PostgreSQL persistence for developer projects."""
from __future__ import annotations
import json
from typing import Any
from uuid import UUID

import psycopg
from psycopg.rows import dict_row
from zyron_api.persistence.postgres import _database_url

_COLUMNS = """project_id, owner_id, name, kind, description, repository_url, targets,
authorization_status, authorization_ref, authorized_by, authorization_valid_until,\nownership_status, ownership_verified_at,
created_at, updated_at"""

async def create_project(*, owner_id: str, name: str, kind: str, description: str,
                         repository_url: str | None, targets: list[dict[str, Any]]) -> dict[str, Any]:
    query = f"""INSERT INTO projects (owner_id, name, kind, description, repository_url, targets)
        VALUES (%s, %s, %s, %s, %s, %s::jsonb) RETURNING {_COLUMNS}"""
    async with await psycopg.AsyncConnection.connect(_database_url(), row_factory=dict_row) as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (owner_id, name, kind, description, repository_url, json.dumps(targets)))
            return dict(await cursor.fetchone())

async def list_projects(*, owner_id: str, limit: int = 50) -> list[dict[str, Any]]:
    query = f"SELECT {_COLUMNS} FROM projects WHERE owner_id = %s ORDER BY created_at DESC LIMIT %s"
    async with await psycopg.AsyncConnection.connect(_database_url(), row_factory=dict_row) as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (owner_id, limit))
            return [dict(row) for row in await cursor.fetchall()]

async def get_project(*, project_id: UUID, owner_id: str) -> dict[str, Any] | None:
    query = f"SELECT {_COLUMNS} FROM projects WHERE project_id = %s AND owner_id = %s"
    async with await psycopg.AsyncConnection.connect(_database_url(), row_factory=dict_row) as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (project_id, owner_id))
            row = await cursor.fetchone()
            return dict(row) if row else None

async def attest_project_authorization(*, project_id: UUID, owner_id: str,
                                       authorization_ref: str, authorized_by: str,
                                       valid_until: Any) -> dict[str, Any] | None:
    """Record a user declaration; this does not independently verify ownership."""
    query = f"""UPDATE projects SET authorization_status = 'attested', authorization_ref = %s,
        authorized_by = %s, authorization_valid_until = %s, updated_at = NOW()
        WHERE project_id = %s AND owner_id = %s RETURNING {_COLUMNS}"""
    async with await psycopg.AsyncConnection.connect(_database_url(), row_factory=dict_row) as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (authorization_ref, authorized_by, valid_until, project_id, owner_id))
            row = await cursor.fetchone()
            return dict(row) if row else None


async def create_ownership_challenge(
    *, project_id: UUID, owner_id: str, method: str, resource: str,
    token_sha256: str, expires_at: Any,
) -> dict[str, Any]:
    """Persist a digest-only, owner-bound proof challenge."""
    query = """
        INSERT INTO project_ownership_challenges
            (project_id, owner_id, method, resource, token_sha256, expires_at)
        SELECT project_id, owner_id, %s, %s, %s, %s
        FROM projects
        WHERE project_id = %s AND owner_id = %s
        RETURNING challenge_id, expires_at
    """
    async with await psycopg.AsyncConnection.connect(_database_url(), row_factory=dict_row) as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """UPDATE project_ownership_challenges SET expires_at = NOW()
                WHERE project_id = %s AND method = %s AND resource = %s AND verified_at IS NULL""",
                (project_id, method, resource),
            )
            await cursor.execute(query, (method, resource, token_sha256, expires_at, project_id, owner_id))
            row = await cursor.fetchone()
            if row is None:
                raise LookupError("Project not found")
            return dict(row)


async def get_pending_ownership_challenge(
    *, project_id: UUID, owner_id: str, method: str, resource: str,
) -> dict[str, Any] | None:
    """Return the latest unexpired challenge for the exact owner and resource."""
    query = """
        SELECT challenge_id, token_sha256, expires_at
        FROM project_ownership_challenges
        WHERE project_id = %s AND owner_id = %s AND method = %s AND resource = %s
          AND verified_at IS NULL AND expires_at > NOW()
        ORDER BY created_at DESC LIMIT 1
    """
    async with await psycopg.AsyncConnection.connect(_database_url(), row_factory=dict_row) as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (project_id, owner_id, method, resource))
            row = await cursor.fetchone()
            return dict(row) if row else None


async def complete_ownership_verification(
    *, challenge_id: UUID, project_id: UUID, owner_id: str,
) -> bool:
    """Atomically consume a live challenge and mark only its bound project verified."""
    async with await psycopg.AsyncConnection.connect(_database_url(), row_factory=dict_row) as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                UPDATE project_ownership_challenges
                SET verified_at = NOW()
                WHERE challenge_id = %s AND project_id = %s AND owner_id = %s
                  AND verified_at IS NULL AND expires_at > NOW()
                RETURNING challenge_id
                """,
                (challenge_id, project_id, owner_id),
            )
            if await cursor.fetchone() is None:
                return False
            await cursor.execute(
                """
                UPDATE projects SET ownership_status = 'verified',
                    ownership_verified_at = NOW(), updated_at = NOW()
                WHERE project_id = %s AND owner_id = %s
                """,
                (project_id, owner_id),
            )
            return cursor.rowcount == 1
