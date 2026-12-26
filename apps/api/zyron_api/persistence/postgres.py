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
    """Persist a project-bound scope after checking the global authorization record."""
    from zyron_api.persistence.db_pool import connection

    if snapshot.project_id is None or snapshot.owner_id == "legacy-unassigned":
        raise RuntimeError("A verified project and authenticated owner are required for new scopes")

    payload = snapshot.model_dump(mode="json")
    query = """
        INSERT INTO scope_snapshots (
            snapshot_id, owner_id, project_id, authorization_ref, authorized_by, valid_until,
            created_at, snapshot_json
        )
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb)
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
                """SELECT authorized_by, confirmed, valid_until
                FROM authorization_records
                WHERE authorization_ref = %s
                FOR SHARE""",
                (snapshot.authorization.authorization_ref,),
            )
            authorization = await cursor.fetchone()
            if (
                authorization is None
                or authorization["authorized_by"] != snapshot.authorization.authorized_by
                or authorization["confirmed"] is not True
                or authorization["valid_until"] != snapshot.authorization.valid_until
            ):
                raise RuntimeError("Authorization reference is already bound to different authorization data")

            await cursor.execute(
                """SELECT owner_id, ownership_status, authorization_status, authorization_ref,
                    authorized_by, authorization_valid_until
                FROM projects WHERE project_id = %s FOR SHARE""",
                (snapshot.project_id,),
            )
            project = await cursor.fetchone()
            if (
                project is None
                or project["owner_id"] != snapshot.owner_id
                or project["ownership_status"] != "verified"
                or project["authorization_status"] != "attested"
                or project["authorization_ref"] != snapshot.authorization.authorization_ref
                or project["authorized_by"] != snapshot.authorization.authorized_by
                or project["authorization_valid_until"] != snapshot.authorization.valid_until
            ):
                raise RuntimeError("Project ownership or authorization is not verified and consistent")

            await cursor.execute(
                query,
                (
                    snapshot.snapshot_id,
                    snapshot.owner_id,
                    snapshot.project_id,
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
                """SELECT snapshot_id, snapshot_json FROM scope_snapshots
                WHERE snapshot_id = %s AND owner_id = %s AND project_id = %s""",
                (snapshot.snapshot_id, snapshot.owner_id, snapshot.project_id),
            )
            existing = await cursor.fetchone()
            if not existing or existing["snapshot_json"] != payload:
                raise RuntimeError("Scope snapshot ID collision or inconsistent persisted payload")
            return str(existing["snapshot_id"])


async def get_scope_snapshot(snapshot_id: str, *, owner_id: str) -> ScopeSnapshot | None:
    """Load only a live scope whose project and authorization bindings still agree."""
    from zyron_api.persistence.db_pool import connection

    query = """
        SELECT snapshot.snapshot_json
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
