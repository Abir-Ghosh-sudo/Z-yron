import os
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import psycopg
import pytest

from zyron_api.persistence.postgres import (
    _database_url,
    get_scope_snapshot,
    save_scope_snapshot,
)
from zyron_api.policy.scope import ScopeRequest, create_scope_snapshot


@pytest.mark.asyncio
async def test_scope_snapshots_are_isolated_by_owner() -> None:
    if not os.getenv("DATABASE_URL"):
        pytest.skip("DATABASE_URL is required for PostgreSQL integration tests")

    owner_id = str(uuid4())
    authorization_ref = f"TEST-{uuid4()}"
    request = ScopeRequest(
        authorization={
            "authorization_ref": authorization_ref,
            "authorized_by": "integration-test",
            "confirmed": True,
            "valid_until": datetime.now(UTC) + timedelta(hours=1),
        },
        targets=[{"origin": "https://owned.example.test"}],
        allowed_test_categories=["passive"],
    )
    snapshot = create_scope_snapshot(request, owner_id=owner_id)

    try:
        await save_scope_snapshot(snapshot)
        assert await get_scope_snapshot(snapshot.snapshot_id, owner_id=owner_id) is not None
        assert await get_scope_snapshot(snapshot.snapshot_id, owner_id=str(uuid4())) is None
    finally:
        async with await psycopg.AsyncConnection.connect(_database_url()) as connection:
            async with connection.cursor() as cursor:
                await cursor.execute(
                    "DELETE FROM scope_snapshots WHERE snapshot_id = %s",
                    (snapshot.snapshot_id,),
                )
                await cursor.execute(
                    "DELETE FROM authorization_records WHERE authorization_ref = %s",
                    (authorization_ref,),
                )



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
