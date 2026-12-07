"""PostgreSQL persistence for opaque, rotating refresh tokens."""
from __future__ import annotations

import hashlib
import secrets
from datetime import UTC, datetime
from uuid import UUID

import psycopg
from psycopg.rows import dict_row

from zyron_api.persistence.postgres import _database_url

REFRESH_TOKEN_TTL_DAYS = 30


class InvalidRefreshToken(ValueError):
    """Raised when a refresh token is invalid, expired, revoked or reused."""


def _hash_token(raw_token: str) -> str:
    if not raw_token or len(raw_token) > 512:
        raise InvalidRefreshToken("Invalid refresh token")
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


async def issue_refresh_token(user_id: UUID) -> str:
    """Create a new token family and return a high-entropy opaque token once."""
    raw = secrets.token_urlsafe(48)
    digest = _hash_token(raw)
    async with await psycopg.AsyncConnection.connect(
        _database_url(), row_factory=dict_row
    ) as conn:
        async with conn.transaction():
            async with conn.cursor() as cursor:
                await cursor.execute(
                    "INSERT INTO refresh_token_families (user_id) VALUES (%s) RETURNING family_id",
                    (user_id,),
                )
                family = await cursor.fetchone()
                await cursor.execute(
                    """
                    INSERT INTO refresh_tokens (family_id, token_hash, expires_at)
                    VALUES (%s, %s, NOW() + (%s * INTERVAL '1 day'))
                    """,
                    (family["family_id"], digest, REFRESH_TOKEN_TTL_DAYS),
                )
    return raw


async def rotate_refresh_token(raw_token: str) -> tuple[UUID, str]:
    """Atomically consume a refresh token and issue its replacement.

    Reuse of a consumed token revokes the complete family, limiting replay after theft.
    """
    digest = _hash_token(raw_token)
    replacement = secrets.token_urlsafe(48)
    replacement_hash = _hash_token(replacement)
    reuse_detected = False
    result: tuple[UUID, str] | None = None

    async with await psycopg.AsyncConnection.connect(
        _database_url(), row_factory=dict_row
    ) as conn:
        async with conn.transaction():
            async with conn.cursor() as cursor:
                await cursor.execute(
                    """
                    SELECT t.token_id, t.family_id, t.expires_at, t.consumed_at,
                           t.revoked_at, f.user_id, f.revoked_at AS family_revoked_at
                    FROM refresh_tokens t
                    JOIN refresh_token_families f USING (family_id)
                    WHERE t.token_hash = %s
                    FOR UPDATE OF t, f
                    """,
                    (digest,),
                )
                row = await cursor.fetchone()
                if row is None:
                    raise InvalidRefreshToken("Invalid refresh token")

                if row["consumed_at"] is not None:
                    await cursor.execute(
                        """
                        UPDATE refresh_token_families
                        SET revoked_at = COALESCE(revoked_at, NOW())
                        WHERE family_id = %s
                        """,
                        (row["family_id"],),
                    )
                    await cursor.execute(
                        """
                        UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, NOW())
                        WHERE family_id = %s
                        """,
                        (row["family_id"],),
                    )
                    reuse_detected = True
                elif (
                    row["revoked_at"] is not None
                    or row["family_revoked_at"] is not None
                    or row["expires_at"] <= datetime.now(UTC)
                ):
                    raise InvalidRefreshToken("Expired or revoked refresh token")
                else:
                    await cursor.execute(
                        """
                        UPDATE refresh_tokens
                        SET consumed_at = NOW(), replaced_by_hash = %s
                        WHERE token_id = %s AND consumed_at IS NULL AND revoked_at IS NULL
                        """,
                        (replacement_hash, row["token_id"]),
                    )
                    await cursor.execute(
                        """
                        INSERT INTO refresh_tokens (family_id, token_hash, expires_at)
                        VALUES (%s, %s, NOW() + (%s * INTERVAL '1 day'))
                        """,
                        (row["family_id"], replacement_hash, REFRESH_TOKEN_TTL_DAYS),
                    )
                    result = (row["user_id"], replacement)

    # Raise only after the transaction commits, so reuse-triggered revocation persists.
    if reuse_detected:
        raise InvalidRefreshToken("Refresh token reuse detected")
    if result is None:
        raise InvalidRefreshToken("Invalid refresh token")
    return result


async def revoke_refresh_token(raw_token: str) -> None:
    """Revoke the complete token family associated with the supplied token."""
    digest = _hash_token(raw_token)
    async with await psycopg.AsyncConnection.connect(_database_url()) as conn:
        async with conn.transaction():
            async with conn.cursor() as cursor:
                await cursor.execute(
                    "SELECT family_id FROM refresh_tokens WHERE token_hash = %s FOR UPDATE",
                    (digest,),
                )
                row = await cursor.fetchone()
                if row is not None:
                    await cursor.execute(
                        """
                        UPDATE refresh_token_families
                        SET revoked_at = COALESCE(revoked_at, NOW())
                        WHERE family_id = %s
                        """,
                        (row[0],),
                    )
                    await cursor.execute(
                        """
                        UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, NOW())
                        WHERE family_id = %s
                        """,
                        (row[0],),
                    )
