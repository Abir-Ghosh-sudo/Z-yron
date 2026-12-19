import os
from uuid import uuid4

import psycopg
import pytest

from zyron_api.auth.rbac import Role
from zyron_api.persistence.postgres import _database_url
from zyron_api.persistence.refresh_tokens import (
    InvalidRefreshToken,
    issue_refresh_token,
    rotate_refresh_token,
)
from zyron_api.persistence.users import create_user


@pytest.mark.asyncio
async def test_refresh_rotation_detects_reuse_and_revokes_the_family() -> None:
    if not os.getenv("DATABASE_URL"):
        pytest.skip("DATABASE_URL is required for PostgreSQL integration tests")

    email = f"{uuid4().hex}@example.test"
    user_id = await create_user(
        email=email,
        display_name="Refresh integration",
        password="test-password-long-enough",
        role=Role.VIEWER,
    )

    try:
        original = await issue_refresh_token(user_id)
        rotated_user_id, replacement = await rotate_refresh_token(original)
        assert rotated_user_id == user_id

        with pytest.raises(InvalidRefreshToken, match="reuse"):
            await rotate_refresh_token(original)

        # Reuse of an old token revokes its entire family, including the replacement.
        with pytest.raises(InvalidRefreshToken):
            await rotate_refresh_token(replacement)
    finally:
        async with await psycopg.AsyncConnection.connect(_database_url()) as db:
            async with db.cursor() as cursor:
                await cursor.execute("DELETE FROM users WHERE user_id = %s", (user_id,))
