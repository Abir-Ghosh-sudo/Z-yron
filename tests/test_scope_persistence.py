import os
import json
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import psycopg
import pytest

from zyron_api.persistence.postgres import _database_url, get_scope_snapshot, save_scope_snapshot
from zyron_api.policy.scope import ScopeRequest, create_scope_snapshot


@pytest.mark.asyncio
async def test_scope_snapshots_are_isolated_by_owner_and_verified_project() -> None:
    if not os.getenv("DATABASE_URL"):
        pytest.skip("DATABASE_URL is required for PostgreSQL integration tests")

    owner_id = str(uuid4())
    project_id = uuid4()
    authorization_ref = f"TEST-{uuid4()}"
    valid_until = datetime.now(UTC) + timedelta(hours=1)
    async with await psycopg.AsyncConnection.connect(_database_url()) as connection:
        async with connection.cursor() as cursor:
            await cursor.execute(
                """
                INSERT INTO projects (
                    project_id, owner_id, name, kind, targets, authorization_status,
                    authorization_ref, authorized_by, authorization_valid_until,
                    ownership_status, ownership_verified_at
                ) VALUES (%s, %s, %s, 'web', %s::jsonb, 'attested', %s, %s, %s, 'verified', NOW())
                """,
                (
                    project_id, owner_id, "scope persistence integration", json.dumps([{"origin": "https://owned.example.test"}]),
                    authorization_ref, "integration-test", valid_until,
                ),
            )

    request = ScopeRequest(
        project_id=project_id,
        authorization={
            "authorization_ref": authorization_ref,
            "authorized_by": "integration-test",
            "confirmed": True,
            "valid_until": valid_until,
        },
        targets=[{"origin": "https://owned.example.test"}],
        allowed_test_categories=["passive"],
    )
    snapshot = create_scope_snapshot(request, owner_id=owner_id)

    await save_scope_snapshot(snapshot)
    assert await get_scope_snapshot(snapshot.snapshot_id, owner_id=owner_id) is not None
    assert await get_scope_snapshot(snapshot.snapshot_id, owner_id=str(uuid4())) is None


@pytest.mark.asyncio
async def test_scope_persistence_rejects_authorization_reference_collision() -> None:
    if not os.getenv("DATABASE_URL"):
        pytest.skip("DATABASE_URL is required for PostgreSQL integration tests")

    owner_id = str(uuid4())
    project_id = uuid4()
    authorization_ref = f"TEST-{uuid4()}"
    valid_until = datetime.now(UTC) + timedelta(hours=1)
    async with await psycopg.AsyncConnection.connect(_database_url()) as connection:
        async with connection.cursor() as cursor:
            await cursor.execute(
                """
                INSERT INTO projects (
                    project_id, owner_id, name, kind, targets, authorization_status,
                    authorization_ref, authorized_by, authorization_valid_until,
                    ownership_status, ownership_verified_at
                ) VALUES (%s, %s, %s, 'web', %s::jsonb, 'attested', %s, %s, %s, 'verified', NOW())
                """,
                (
                    project_id, owner_id, "authorization collision integration",
                    json.dumps([{"origin": "https://owned.example.test"}]),
                    authorization_ref, "expected-owner", valid_until,
                ),
            )
            await cursor.execute(
                """INSERT INTO authorization_records (authorization_ref, authorized_by, confirmed, valid_until)
                VALUES (%s, %s, TRUE, %s)""",
                (authorization_ref, "different-owner", valid_until),
            )

    request = ScopeRequest(
        project_id=project_id,
        authorization={
            "authorization_ref": authorization_ref,
            "authorized_by": "expected-owner",
            "confirmed": True,
            "valid_until": valid_until,
        },
        targets=[{"origin": "https://owned.example.test"}],
        allowed_test_categories=["passive"],
    )
    snapshot = create_scope_snapshot(request, owner_id=owner_id)
    with pytest.raises(RuntimeError, match="Authorization reference"):
        await save_scope_snapshot(snapshot)


@pytest.mark.asyncio
async def test_async_database_pool_checks_out_a_connection() -> None:
    if not os.getenv("DATABASE_URL"):
        pytest.skip("DATABASE_URL is required for PostgreSQL integration tests")

    from zyron_api.persistence.db_pool import close_pool, connection, open_pool

    await open_pool()
    try:
        async with connection() as conn:
            async with conn.cursor() as cursor:
                await cursor.execute("SELECT 1")
                assert (await cursor.fetchone())["?column?"] == 1
    finally:
        await close_pool()
