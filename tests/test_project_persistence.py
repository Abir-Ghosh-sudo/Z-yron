import os
from uuid import uuid4

import psycopg
import pytest

from zyron_api.persistence.postgres import _database_url
from zyron_api.persistence.projects import create_project, get_project


@pytest.mark.asyncio
async def test_project_records_are_isolated_by_owner() -> None:
    if not os.getenv("DATABASE_URL"):
        pytest.skip("DATABASE_URL is required for PostgreSQL integration tests")

    owner_id = str(uuid4())
    project = await create_project(
        owner_id=owner_id,
        name="Owner isolation integration test",
        kind="local",
        description="Temporary test fixture",
        repository_url=None,
        targets=[],
    )
    project_id = project["project_id"]

    try:
        assert await get_project(project_id=project_id, owner_id=owner_id) is not None
        assert await get_project(project_id=project_id, owner_id=str(uuid4())) is None
    finally:
        async with await psycopg.AsyncConnection.connect(_database_url()) as connection:
            async with connection.cursor() as cursor:
                await cursor.execute(
                    "DELETE FROM projects WHERE project_id = %s",
                    (project_id,),
                )
