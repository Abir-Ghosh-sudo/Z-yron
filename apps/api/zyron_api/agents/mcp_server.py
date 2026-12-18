"""Authenticated Model Context Protocol server for Z-yron.

The initial transport is stdio. The host launches one process per connected agent;
the process receives a one-time Agent Hub connection token through its environment.
No token is accepted from tool arguments, and the token is revalidated on every call.
"""
from __future__ import annotations

import json
import logging
import os
from typing import Any
from uuid import UUID

import psycopg
from mcp.server import MCPServer
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver.exceptions import ToolError

from zyron_api.agents.registry import list_agent_profiles
from zyron_api.agents.service import hash_connection_token
from zyron_api.persistence.agents import (
    authenticate_agent_connection,
    authenticate_agent_connection_identity,
)
from zyron_api.persistence.audit import record_audit_event
from zyron_api.persistence.postgres import DatabaseNotConfigured
from zyron_api.persistence.scans import cancel_queued_scan, get_scan, list_scans

logger = logging.getLogger("zyron.mcp")


def _public_scan(row: dict[str, Any]) -> dict[str, Any]:
    """Convert a database row to a safe, JSON-compatible scan representation."""
    return {
        "scan_id": str(row["scan_id"]),
        "scope_snapshot_id": row["scope_snapshot_id"],
        "status": row["status"],
        "created_at": row["created_at"].isoformat(),
        "started_at": row["started_at"].isoformat() if row["started_at"] else None,
        "finished_at": row["finished_at"].isoformat() if row["finished_at"] else None,
        "error_code": row["error_code"],
    }


def create_mcp_server(
    connection_token: str | None = None,
    *,
    token_verifier: TokenVerifier | None = None,
    auth: AuthSettings | None = None,
) -> MCPServer:
    """Build an MCP server for legacy STDIO credentials or request-scoped OAuth identities."""
    if connection_token is not None and (len(connection_token) < 20 or len(connection_token) > 256):
        raise ValueError("A valid Z-yron agent connection token is required")
    token_hash = hash_connection_token(connection_token) if connection_token else None
    server = MCPServer(
        "Z-yron",
        instructions=(
            "You are connected to the user's Z-yron security platform. "
            "Only access data belonging to the authenticated registered agent owner. "
            "A scan record being queued does not mean a security scan has executed. "
            "Never infer authorization or expand an approved assessment scope. "
            "Use only the tools exposed by this server; no arbitrary shell or network tool exists."
        ),
        token_verifier=token_verifier,
        auth=auth,
    )

    async def require_live_connection() -> dict[str, Any]:
        try:
            if token_hash is not None:
                connection = await authenticate_agent_connection(token_hash=token_hash)
            else:
                access_token = get_access_token()
                claims = access_token.claims if access_token is not None else {}
                owner_id = access_token.subject if access_token is not None else None
                agent_id = claims.get("zyron_agent_id") if isinstance(claims, dict) else None
                raw_connection_id = claims.get("zyron_connection_id") if isinstance(claims, dict) else None
                if not isinstance(owner_id, str) or not isinstance(agent_id, str) or not isinstance(raw_connection_id, str):
                    raise ToolError("An authenticated Z-yron OAuth identity is required.")
                try:
                    connection_id = UUID(raw_connection_id)
                except ValueError as exc:
                    raise ToolError("The OAuth token has an invalid Z-yron connection claim.") from exc
                connection = await authenticate_agent_connection_identity(
                    owner_id=owner_id, connection_id=connection_id, agent_id=agent_id
                )
        except DatabaseNotConfigured as exc:
            raise ToolError("Z-yron database is not configured.") from exc
        except psycopg.Error as exc:
            logger.exception("MCP connection validation failed")
            raise ToolError("Z-yron could not validate this agent connection.") from exc
        if connection is None:
            raise ToolError("This Z-yron agent connection is invalid or revoked.")
        return connection

    def require_oauth_scope(scope: str) -> None:
        """Enforce per-tool scopes for HTTP OAuth requests; STDIO remains process-scoped."""
        access_token = get_access_token()
        if access_token is not None and scope not in access_token.scopes:
            raise ToolError(f"This operation requires the {scope} scope.")

    @server.tool()
    async def list_security_specialists() -> str:
        """List Z-yron's specialist security-agent profiles and their responsibilities."""
        await require_live_connection()
        return json.dumps(list_agent_profiles(), separators=(",", ":"))

    @server.tool()
    async def get_my_connection_status() -> str:
        """Return the identity and liveness status of this authenticated agent connection."""
        connection = await require_live_connection()
        safe = {
            "connection_id": str(connection["agent_connection_id"]),
            "agent_id": connection["agent_id"],
            "display_name": connection["display_name"],
            "protocol": connection["protocol"],
            "capabilities": connection["capabilities"],
            "status": connection["status"],
            "connected_at": connection["connected_at"].isoformat(),
            "last_seen_at": connection["last_seen_at"].isoformat(),
        }
        return json.dumps(safe, separators=(",", ":"))

    @server.tool()
    async def list_my_assessments(limit: int = 20) -> str:
        """List assessment records created by this agent owner's account (1-50)."""
        require_oauth_scope("assessments:read")
        if not 1 <= limit <= 50:
            raise ToolError("limit must be between 1 and 50.")
        connection = await require_live_connection()
        try:
            rows = await list_scans(requested_by=str(connection["owner_id"]), limit=limit)
        except (DatabaseNotConfigured, psycopg.Error) as exc:
            raise ToolError("Z-yron could not load assessment records.") from exc
        return json.dumps([_public_scan(row) for row in rows], separators=(",", ":"))

    @server.tool()
    async def get_my_assessment(scan_id: str) -> str:
        """Read one assessment record owned by the authenticated agent owner's account."""
        require_oauth_scope("assessments:read")
        connection = await require_live_connection()
        try:
            parsed_id = UUID(scan_id)
        except ValueError as exc:
            raise ToolError("scan_id must be a valid UUID.") from exc
        try:
            row = await get_scan(scan_id=parsed_id, requested_by=str(connection["owner_id"]))
        except (DatabaseNotConfigured, psycopg.Error) as exc:
            raise ToolError("Z-yron could not load this assessment.") from exc
        if row is None:
            raise ToolError("Assessment not found.")
        return json.dumps(_public_scan(row), separators=(",", ":"))

    @server.tool()
    async def cancel_my_queued_assessment(scan_id: str) -> str:
        """Cancel an assessment only if it belongs to this owner and is still queued."""
        require_oauth_scope("assessments:cancel")
        connection = await require_live_connection()
        try:
            parsed_id = UUID(scan_id)
        except ValueError as exc:
            raise ToolError("scan_id must be a valid UUID.") from exc
        owner_id = str(connection["owner_id"])
        try:
            row = await cancel_queued_scan(scan_id=parsed_id, requested_by=owner_id)
            if row is None:
                existing = await get_scan(scan_id=parsed_id, requested_by=owner_id)
                if existing is None:
                    raise ToolError("Assessment not found.")
                raise ToolError("Only queued assessments can be cancelled.")
            await record_audit_event(
                actor_id=owner_id,
                action="scan.cancel",
                resource_type="scan",
                resource_id=str(parsed_id),
                outcome="completed",
                details={"source": "mcp", "status": "cancelled"},
            )
        except ToolError:
            raise
        except (DatabaseNotConfigured, psycopg.Error) as exc:
            raise ToolError("Z-yron could not cancel this assessment.") from exc
        return json.dumps(_public_scan(row), separators=(",", ":"))

    return server


def main() -> None:
    """Run the authenticated MCP server over stdio for a local MCP host."""
    token = os.getenv("ZYRON_AGENT_TOKEN", "").strip()
    if not token:
        raise SystemExit(
            "ZYRON_AGENT_TOKEN is required. Register an agent in Z-yron Agent Hub "
            "and provide its one-time connection token to this process."
        )
    server = create_mcp_server(token)
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
