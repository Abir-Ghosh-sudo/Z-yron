"""PostgreSQL persistence for user accounts.

No public self-registration endpoint is provided. Accounts are provisioned by a trusted
operator until invitation, verification and abuse controls are implemented.
"""
from __future__ import annotations

from typing import Any
from uuid import UUID

import psycopg
from psycopg.rows import dict_row

from zyron_api.auth.rbac import Role
from zyron_api.auth.security import hash_password
from zyron_api.persistence.postgres import _database_url


class DuplicateUserError(ValueError):
    """Raised when an account already exists for the normalized email."""


def normalize_email(email: str) -> str:
    normalized = email.strip().casefold()
    if len(normalized) > 320 or normalized.count("@") != 1:
        raise ValueError("A valid email address is required")
    local, domain = normalized.split("@", 1)
    if not local or not domain or "." not in domain:
        raise ValueError("A valid email address is required")
    return normalized


async def create_user(
    *,
    email: str,
    display_name: str,
    password: str,
    role: Role = Role.VIEWER,
) -> UUID:
    """Create an account with an Argon2 password hash and explicit role."""
    clean_name = display_name.strip()
    if not clean_name or len(clean_name) > 120:
        raise ValueError("display_name must be between 1 and 120 characters")
    normalized = normalize_email(email)
    encoded_password = hash_password(password)
    query = """
        INSERT INTO users (email, email_normalized, display_name, password_hash, role)
        VALUES (%s, %s, %s, %s, %s)
        ON CONFLICT (email_normalized) DO NOTHING
        RETURNING user_id
    """
    async with await psycopg.AsyncConnection.connect(_database_url(), row_factory=dict_row) as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                query,
                (email.strip(), normalized, clean_name, encoded_password, role.value),
            )
            row = await cursor.fetchone()
            if row is None:
                raise DuplicateUserError("An account already exists for this email")
            return row["user_id"]


async def get_user_for_login(email: str) -> dict[str, Any] | None:
    """Return the minimum account fields required for login verification."""
    normalized = normalize_email(email)
    query = """
        SELECT user_id, email, display_name, password_hash, role,
               is_active, locked_until
        FROM users
        WHERE email_normalized = %s
    """
    async with await psycopg.AsyncConnection.connect(_database_url(), row_factory=dict_row) as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (normalized,))
            return await cursor.fetchone()


async def record_failed_login(user_id: UUID) -> None:
    """Increment failed attempts and apply a 15-minute account lock after five failures."""
    query = """
        UPDATE users
        SET failed_login_count = failed_login_count + 1,
            locked_until = CASE
                WHEN failed_login_count + 1 >= 5 THEN NOW() + INTERVAL '15 minutes'
                ELSE locked_until
            END,
            updated_at = NOW()
        WHERE user_id = %s
    """
    async with await psycopg.AsyncConnection.connect(_database_url()) as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (user_id,))


async def mark_user_login(user_id: UUID) -> None:
    """Record a successful login and clear the consecutive failure counter."""
    query = """
        UPDATE users
        SET last_login_at = NOW(), failed_login_count = 0,
            locked_until = NULL, updated_at = NOW()
        WHERE user_id = %s
    """
    async with await psycopg.AsyncConnection.connect(_database_url()) as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (user_id,))


async def get_user_by_id(user_id: UUID) -> dict[str, Any] | None:
    """Return the minimal account identity used when refreshing a session."""
    query = """
        SELECT user_id, display_name, role, is_active
        FROM users
        WHERE user_id = %s
    """
    async with await psycopg.AsyncConnection.connect(_database_url(), row_factory=dict_row) as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (user_id,))
            return await cursor.fetchone()
