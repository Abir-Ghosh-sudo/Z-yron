"""Authenticated Universal Agent Hub connection management."""
from __future__ import annotations

from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, Header, HTTPException, Query, status

from zyron_api.agents.adapters import get_adapter, list_adapters
from zyron_api.agents.models import (
    AgentConnection, AgentHeartbeat, AgentRegistration, AgentRegistrationResponse,
)
from zyron_api.agents.service import hash_connection_token, issue_connection_token
from zyron_api.auth.dependencies import Principal, require_permissions
from zyron_api.auth.rbac import Permission
from zyron_api.persistence.agents import (
    create_agent_connection, get_agent_connection, heartbeat_agent_connection,
    list_agent_connections, revoke_agent_connection,
)
from zyron_api.persistence.audit import record_audit_event
from zyron_api.persistence.postgres import DatabaseNotConfigured

router = APIRouter(prefix="/api/v1/agent-hub", tags=["universal-agent-hub"])


def _connection(row: dict[str, object]) -> AgentConnection:
    return AgentConnection.model_validate(row)


def _database_unavailable() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Agent Hub persistence is unavailable",
    )


@router.get("/adapters")
async def adapters() -> dict[str, object]:
    """List supported connection protocol descriptors (not vendor compatibility claims)."""
    return {"adapters": list_adapters()}


@router.post("/connections", response_model=AgentRegistrationResponse,
             status_code=status.HTTP_201_CREATED)
async def register_connection(
    payload: AgentRegistration,
    principal: Principal = Depends(require_permissions(Permission.AGENT_MANAGE)),
) -> AgentRegistrationResponse:
    """Register an agent-initiated connection and return its token exactly once."""
    if get_adapter(payload.protocol) is None:
        raise HTTPException(status_code=422, detail="Unsupported connection protocol")
    token, token_hash = issue_connection_token()
    try:
        row = await create_agent_connection(
            owner_id=principal.user_id, agent_id=payload.agent_id,
            display_name=payload.display_name, protocol=payload.protocol,
            capabilities=payload.capabilities, metadata=payload.metadata,
            token_hash=token_hash,
        )
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Agent Hub persistence is not configured") from None
    except psycopg.Error:
        raise _database_unavailable() from None
    return AgentRegistrationResponse(connection=_connection(row), connection_token=token)


@router.get("/connections", response_model=list[AgentConnection])
async def list_connections(
    limit: int = Query(default=50, ge=1, le=100),
    principal: Principal = Depends(require_permissions(Permission.AGENT_READ)),
) -> list[AgentConnection]:
    try:
        rows = await list_agent_connections(owner_id=principal.user_id, limit=limit)
        return [_connection(row) for row in rows]
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Agent Hub persistence is not configured") from None
    except psycopg.Error:
        raise _database_unavailable() from None


@router.get("/connections/{connection_id}", response_model=AgentConnection)
async def read_connection(
    connection_id: UUID,
    principal: Principal = Depends(require_permissions(Permission.AGENT_READ)),
) -> AgentConnection:
    try:
        row = await get_agent_connection(connection_id=connection_id, owner_id=principal.user_id)
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Agent Hub persistence is not configured") from None
    except psycopg.Error:
        raise _database_unavailable() from None
    if row is None:
        raise HTTPException(status_code=404, detail="Agent connection not found")
    return _connection(row)


@router.post("/heartbeat", response_model=AgentConnection)
async def agent_heartbeat(
    payload: AgentHeartbeat,
    x_agent_token: str = Header(default="", alias="X-Agent-Token", max_length=256),
) -> AgentConnection:
    """Agent-to-hub liveness endpoint; revoked credentials cannot reconnect."""
    if len(x_agent_token) < 20:
        raise HTTPException(status_code=401, detail="Agent connection token required")
    try:
        row = await heartbeat_agent_connection(
            token_hash=hash_connection_token(x_agent_token),
            capabilities=payload.capabilities,
        )
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Agent Hub persistence is not configured") from None
    except psycopg.Error:
        raise _database_unavailable() from None
    if row is None:
        raise HTTPException(status_code=401, detail="Invalid or revoked agent connection")
    return _connection(row)


@router.delete("/connections/{connection_id}", status_code=status.HTTP_204_NO_CONTENT)
async def disconnect_agent(
    connection_id: UUID,
    principal: Principal = Depends(require_permissions(Permission.AGENT_MANAGE)),
) -> None:
    try:
        row = await revoke_agent_connection(connection_id=connection_id, owner_id=principal.user_id)
        if row is None:
            existing = await get_agent_connection(connection_id=connection_id, owner_id=principal.user_id)
            if existing is None:
                raise HTTPException(status_code=404, detail="Agent connection not found")
            raise HTTPException(status_code=409, detail="Agent connection is already revoked")
        await record_audit_event(
            actor_id=principal.user_id, action="agent.disconnect",
            resource_type="agent_connection", resource_id=str(connection_id),
            outcome="completed",
        )
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Agent Hub persistence is not configured") from None
    except psycopg.Error:
        raise _database_unavailable() from None
