"""Owner-isolated PostgreSQL persistence for developer projects."""
from __future__ import annotations
import json
from typing import Any
from uuid import UUID

import psycopg
from psycopg.rows import dict_row
from zyron_api.persistence.postgres import _database_url

_COLUMNS = """project_id, owner_id, name, kind, description, repository_url, targets,
authorization_status, authorization_ref, authorized_by, authorization_valid_until,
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
