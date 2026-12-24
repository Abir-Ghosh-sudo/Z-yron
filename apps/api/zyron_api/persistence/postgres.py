"""PostgreSQL persistence adapter for immutable, owner-scoped assessment snapshots.

Repository operations use the lifespan-managed bounded async connection pool. A
short-lived connection fallback is retained for isolated use without FastAPI lifespan.
"""
from __future__ import annotations

import json
import os
from typing import Any

import psycopg

from zyron_api.policy.scope import ScopeSnapshot


class DatabaseNotConfigured(RuntimeError):
    """Raised when persistence is requested without DATABASE_URL."""


def _database_url() -> str:
    value = os.getenv("DATABASE_URL", "").strip()
    if not value:
        raise DatabaseNotConfigured("DATABASE_URL is not configured")
    # psycopg expects postgresql://, while some .env templates use SQLAlchemy's
    # postgresql+psycopg:// driver-qualified form.
    if value.startswith("postgresql+psycopg://"):
        value = "postgresql://" + value.removeprefix("postgresql+psycopg://")
    return value


async def check_database() -> bool:
    """Return whether PostgreSQL accepts a bounded readiness probe."""
    try:
        async with await psycopg.AsyncConnection.connect(
            _database_url(), connect_timeout=3, application_name="zyron-readiness"
        ) as conn:
            async with conn.cursor() as cursor:
                await cursor.execute("SELECT 1")
                row = await cursor.fetchone()
                return row is not None and row[0] == 1
    except (DatabaseNotConfigured, psycopg.Error):
        return False


async def save_scope_snapshot(snapshot: ScopeSnapshot) -> str:
    """Persist a frozen scope snapshot; duplicate IDs are treated as idempotent."""
    from zyron_api.persistence.db_pool import connection

    payload = snapshot.model_dump(mode="json")
    query = """
        INSERT INTO scope_snapshots (
            snapshot_id, owner_id, authorization_ref, authorized_by, valid_until,
            created_at, snapshot_json
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb)
        ON CONFLICT (snapshot_id) DO NOTHING
        RETURNING snapshot_id
    """
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                INSERT INTO authorization_records (
                    authorization_ref, authorized_by, confirmed, valid_until
                )
                VALUES (%s, %s, TRUE, %s)
                ON CONFLICT (authorization_ref) DO NOTHING
                """,
                (
                    snapshot.authorization.authorization_ref,
                    snapshot.authorization.authorized_by,
                    snapshot.authorization.valid_until,
                ),
            )
            await cursor.execute(
                """
                SELECT authorized_by, confirmed, valid_until
                FROM authorization_records
                WHERE authorization_ref = %s
                FOR SHARE
                """,
                (snapshot.authorization.authorization_ref,),
            )
            authorization = await cursor.fetchone()
            if (
                authorization is None
                or authorization["authorized_by"] != snapshot.authorization.authorized_by
                or authorization["confirmed"] is not True
                or authorization["valid_until"] != snapshot.authorization.valid_until
            ):
                raise RuntimeError(
                    "Authorization reference is already bound to different authorization data"
                )
            await cursor.execute(
                query,
                (
                    snapshot.snapshot_id,
                    snapshot.owner_id,
                    snapshot.authorization.authorization_ref,
                    snapshot.authorization.authorized_by,
                    snapshot.authorization.valid_until,
                    snapshot.created_at,
                    json.dumps(payload),
                ),
            )
            row = await cursor.fetchone()
            if row:
                return str(row["snapshot_id"])
            await cursor.execute(
                "SELECT snapshot_id, snapshot_json FROM scope_snapshots WHERE snapshot_id = %s AND owner_id = %s",
                (snapshot.snapshot_id, snapshot.owner_id),
            )
            existing = await cursor.fetchone()
            if not existing or existing["snapshot_json"] != payload:
                raise RuntimeError("Scope snapshot ID collision or inconsistent persisted payload")
            return str(existing["snapshot_id"])


async def get_scope_snapshot(snapshot_id: str, *, owner_id: str) -> ScopeSnapshot | None:
    """Load a snapshot only when it belongs to the authenticated principal."""
    from zyron_api.persistence.db_pool import connection

    query = """
        SELECT snapshot.snapshot_json
        FROM scope_snapshots AS snapshot
        JOIN authorization_records AS authorization
          ON authorization.authorization_ref = snapshot.authorization_ref
        WHERE snapshot.snapshot_id = %s
          AND snapshot.owner_id = %s
          AND snapshot.valid_until > NOW()
          AND authorization.confirmed = TRUE
          AND authorization.valid_until > NOW()
          AND authorization.authorized_by = snapshot.authorized_by
          AND authorization.valid_until = snapshot.valid_until
          AND NULLIF(
                snapshot.snapshot_json -> 'authorization' ->> 'valid_until', ''
              )::timestamptz = snapshot.valid_until
          AND snapshot.snapshot_json ->> 'owner_id' = snapshot.owner_id
    """
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (snapshot_id, owner_id))
            row: dict[str, Any] | None = await cursor.fetchone()
            if row is None:
                return None
            snapshot = ScopeSnapshot.model_validate(row["snapshot_json"])
            if snapshot.owner_id != owner_id:
                raise RuntimeError("Persisted scope owner does not match its database owner")
            return snapshot
