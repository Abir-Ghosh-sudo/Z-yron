"""PostgreSQL persistence for user-owned agent connections."""
from __future__ import annotations

import json
from typing import Any
from uuid import UUID

import psycopg
from psycopg.rows import dict_row

from zyron_api.persistence.postgres import _database_url


_COLUMNS = """
agent_connection_id, owner_id, agent_id, display_name, protocol,
capabilities, metadata, status, connected_at, last_seen_at, revoked_at
"""


async def create_agent_connection(
    *,
    owner_id: str, agent_id: str, display_name: str, protocol: str,
    capabilities: list[str], metadata: dict[str, str], token_hash: str,
) -> dict[str, Any]:
    """Create a connection and its audit event atomically."""
    insert_query = f"""
        INSERT INTO agent_connections (
            owner_id, agent_id, display_name, protocol, capabilities, metadata, token_hash
        ) VALUES (%s, %s, %s, %s, %s::jsonb, %s::jsonb, %s)
        RETURNING {_COLUMNS}
    """
    audit_query = """
        INSERT INTO audit_events (
            actor_id, action, resource_type, resource_id, outcome, details
        ) VALUES (%s, %s, %s, %s, %s, %s::jsonb)
    """
    async with await psycopg.AsyncConnection.connect(_database_url(), row_factory=dict_row) as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(insert_query, (
                owner_id, agent_id, display_name, protocol, json.dumps(capabilities),
                json.dumps(metadata), token_hash,
            ))
            row = await cursor.fetchone()
            if row is None:
                raise RuntimeError("Agent connection insert returned no row")
            await cursor.execute(audit_query, (
                owner_id, "agent.connect", "agent_connection",
                str(row["agent_connection_id"]), "completed",
                json.dumps({"protocol": protocol, "agent_id": agent_id}),
            ))
            return dict(row)


async def list_agent_connections(*, owner_id: str, limit: int = 50) -> list[dict[str, Any]]:
    query = f"""
        SELECT {_COLUMNS},
            CASE WHEN status = 'active' AND last_seen_at < NOW() - INTERVAL '90 seconds'
                 THEN 'offline' ELSE status END AS effective_status
        FROM agent_connections
        WHERE owner_id = %s
        ORDER BY connected_at DESC
        LIMIT %s
    """
    async with await psycopg.AsyncConnection.connect(_database_url(), row_factory=dict_row) as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (owner_id, limit))
            rows = [dict(row) for row in await cursor.fetchall()]
            for row in rows:
                row["status"] = row.pop("effective_status")
            return rows


async def get_agent_connection(*, connection_id: UUID, owner_id: str) -> dict[str, Any] | None:
    query = f"""
        SELECT {_COLUMNS},
            CASE WHEN status = 'active' AND last_seen_at < NOW() - INTERVAL '90 seconds'
                 THEN 'offline' ELSE status END AS effective_status
        FROM agent_connections
        WHERE agent_connection_id = %s AND owner_id = %s
    """
    async with await psycopg.AsyncConnection.connect(_database_url(), row_factory=dict_row) as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (connection_id, owner_id))
            row = await cursor.fetchone()
            if row is None:
                return None
            result = dict(row)
            result["status"] = result.pop("effective_status")
            return result


async def heartbeat_agent_connection(
    *, token_hash: str, capabilities: list[str] | None = None,
) -> dict[str, Any] | None:
    if capabilities is None:
        query = f"""
            UPDATE agent_connections SET last_seen_at = NOW(), status = 'active'
            WHERE token_hash = %s AND status != 'revoked'
            RETURNING {_COLUMNS}
        """
        params: tuple[Any, ...] = (token_hash,)
    else:
        query = f"""
            UPDATE agent_connections SET last_seen_at = NOW(), status = 'active',
                capabilities = %s::jsonb
            WHERE token_hash = %s AND status != 'revoked'
            RETURNING {_COLUMNS}
        """
        params = (json.dumps(capabilities), token_hash)
    async with await psycopg.AsyncConnection.connect(_database_url(), row_factory=dict_row) as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, params)
            row = await cursor.fetchone()
            return dict(row) if row else None


async def revoke_agent_connection(*, connection_id: UUID, owner_id: str) -> dict[str, Any] | None:
    query = f"""
        UPDATE agent_connections
        SET status = 'revoked', revoked_at = NOW()
        WHERE agent_connection_id = %s AND owner_id = %s AND status != 'revoked'
        RETURNING {_COLUMNS}
    """
    async with await psycopg.AsyncConnection.connect(_database_url(), row_factory=dict_row) as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (connection_id, owner_id))
            row = await cursor.fetchone()
            return dict(row) if row else None



async def authenticate_agent_connection(*, token_hash: str) -> dict[str, Any] | None:
    """Validate a live MCP agent credential and refresh its liveness timestamp."""
    query = f"""
        UPDATE agent_connections
        SET last_seen_at = NOW()
        WHERE token_hash = %s AND status = 'active'
        RETURNING {_COLUMNS}
    """
    async with await psycopg.AsyncConnection.connect(_database_url(), row_factory=dict_row) as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (token_hash,))
            row = await cursor.fetchone()
            return dict(row) if row else None


async def authenticate_agent_connection_identity(
    *, owner_id: str, agent_id: str,
) -> dict[str, Any] | None:
    """Resolve an OAuth subject + Z-yron agent claim to one active owned connection."""
    query = f"""
        UPDATE agent_connections
        SET last_seen_at = NOW()
        WHERE owner_id = %s AND agent_id = %s AND status = 'active'
        RETURNING {_COLUMNS}
    """
    async with await psycopg.AsyncConnection.connect(_database_url(), row_factory=dict_row) as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (owner_id, agent_id))
            rows = await cursor.fetchall()
            # Ambiguous mappings fail closed; one OAuth identity must resolve to one connection.
            if len(rows) != 1:
                return None
            return dict(rows[0])
