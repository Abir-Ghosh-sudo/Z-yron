"""Authenticated, stateless MCP Streamable HTTP endpoint for the Universal Agent Hub.

Implements initialize, notifications/initialized, tools/list, tools/call and ping.
The same owner checks, scope validation and task services are used by REST and MCP.
"""
from __future__ import annotations

import json
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import ValidationError

from zyron_api.agents.runtime_router import TaskDispatch, dispatch_task
from zyron_api.agents.workflows_router import WorkflowExecuteRequest, execute_workflow
from zyron_api.auth.dependencies import Principal, get_current_principal
from zyron_api.auth.rbac import Permission, has_permissions
from zyron_api.persistence.agent_tasks import get_agent_task
from zyron_api.persistence.agents import list_agent_connections

router = APIRouter(tags=["mcp"])

_TOOLS = [
    {
        "name": "agent_hub_list_connections",
        "description": "List only the authenticated user's connected agents and capabilities.",
        "inputSchema": {
            "type": "object",
            "properties": {"limit": {"type": "integer", "minimum": 1, "maximum": 100}},
            "additionalProperties": False,
        },
    },
    {
        "name": "agent_hub_dispatch_task",
        "description": "Queue a bounded task for one of the authenticated user's connected agents. Requires an owned, valid scope snapshot.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "connection_id": {"type": "string", "format": "uuid"},
                "scope_snapshot_id": {"type": "string", "minLength": 8, "maxLength": 100},
                "objective": {"type": "string", "minLength": 1, "maxLength": 4000},
                "required_capabilities": {
                    "type": "array", "items": {"type": "string"}, "maxItems": 32,
                },
                "max_attempts": {"type": "integer", "minimum": 1, "maximum": 5},
                "approval_confirmed": {"type": "boolean"},
            },
            "required": ["connection_id", "scope_snapshot_id", "objective", "approval_confirmed"],
            "additionalProperties": False,
        },
    },
    {
        "name": "agent_hub_execute_workflow",
        "description": "Execute a dependency-aware multi-agent workflow across the authenticated user's registered agent connections. Every task requires explicit approval confirmation and an owned, unexpired scope snapshot.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "scope_snapshot_id": {"type": "string", "minLength": 8, "maxLength": 100},
                "max_concurrency": {"type": "integer", "minimum": 1, "maximum": 16},
                "tasks": {
                    "type": "array", "minItems": 1, "maxItems": 32,
                    "items": {
                        "type": "object",
                        "properties": {
                            "task_id": {"type": "string", "minLength": 1, "maxLength": 100},
                            "connection_id": {"type": "string", "format": "uuid"},
                            "objective": {"type": "string", "minLength": 1, "maxLength": 4000},
                            "depends_on": {"type": "array", "items": {"type": "string"}, "maxItems": 32},
                            "required_capabilities": {"type": "array", "items": {"type": "string"}, "maxItems": 32},
                            "timeout_seconds": {"type": "number", "minimum": 5, "maximum": 900},
                            "max_attempts": {"type": "integer", "minimum": 1, "maximum": 5},
                            "approval_confirmed": {"type": "boolean"}
                        },
                        "required": ["task_id", "connection_id", "objective", "approval_confirmed"],
                        "additionalProperties": False
                    }
                }
            },
            "required": ["scope_snapshot_id", "tasks"],
            "additionalProperties": false
        }
    },
    {
        "name": "agent_hub_get_task",
        "description": "Read a task owned by the authenticated user.",
        "inputSchema": {
            "type": "object",
            "properties": {"task_id": {"type": "string", "format": "uuid"}},
            "required": ["task_id"],
            "additionalProperties": False,
        },
    },
]


def _rpc(request_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _error(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _allowed(principal: Principal, permission: Permission) -> bool:
    return has_permissions(principal.role, frozenset({permission}))


@router.post("/mcp")
async def mcp_http(
    request: Request,
    response: Response,
    principal: Principal = Depends(get_current_principal),
) -> dict[str, Any] | Response:
    """MCP Streamable HTTP JSON-RPC endpoint; bearer auth is required per request."""
    try:
        body = await request.json()
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="Invalid JSON-RPC body") from None
    if (
        not isinstance(body, dict)
        or body.get("jsonrpc") != "2.0"
        or not isinstance(body.get("method"), str)
    ):
        raise HTTPException(status_code=400, detail="Invalid JSON-RPC request")

    method = body["method"]
    requested_version = request.headers.get("MCP-Protocol-Version")
    if requested_version and requested_version != "2025-03-26":
        raise HTTPException(status_code=400, detail="Unsupported MCP protocol version")
    response.headers["MCP-Protocol-Version"] = "2025-03-26"
    params = body.get("params") or {}
    request_id = body.get("id")
    if not isinstance(params, dict):
        return _error(request_id, -32602, "Invalid params")
    if method.startswith("notifications/"):
        return Response(status_code=202, headers={"MCP-Protocol-Version": "2025-03-26"})
    if method == "initialize":
        return _rpc(request_id, {
            "protocolVersion": "2025-03-26",
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "zyron-universal-agent-hub", "version": "1.0.0"},
        })
    if method == "ping":
        return _rpc(request_id, {})
    if method == "tools/list":
        return _rpc(request_id, {"tools": _TOOLS})
    if method != "tools/call":
        return _error(request_id, -32601, "Method not found")

    name = params.get("name")
    arguments = params.get("arguments") or {}
    if not isinstance(arguments, dict):
        return _error(request_id, -32602, "Tool arguments must be an object")

    try:
        if name == "agent_hub_list_connections":
            if not _allowed(principal, Permission.AGENT_READ):
                return _error(request_id, -32003, "Insufficient permissions")
            limit = arguments.get("limit", 50)
            if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
                return _error(request_id, -32602, "limit must be an integer from 1 to 100")
            rows = await list_agent_connections(owner_id=principal.user_id, limit=limit)
            result = {
                "connections": [
                    {key: str(value) if key == "agent_connection_id" else value for key, value in row.items()}
                    for row in rows
                ]
            }
        elif name == "agent_hub_dispatch_task":
            if not _allowed(principal, Permission.AGENT_MANAGE):
                return _error(request_id, -32003, "Insufficient permissions")
            connection_id = UUID(arguments["connection_id"])
            task_data = {key: value for key, value in arguments.items() if key != "connection_id"}
            payload = TaskDispatch.model_validate(task_data)
            result = await dispatch_task(connection_id, payload, principal)
        elif name == "agent_hub_execute_workflow":
            if not _allowed(principal, Permission.AGENT_MANAGE):
                return _error(request_id, -32003, "Insufficient permissions")
            payload = WorkflowExecuteRequest.model_validate(arguments)
            result = await execute_workflow(payload, principal)
        elif name == "agent_hub_get_task":
            if not _allowed(principal, Permission.AGENT_READ):
                return _error(request_id, -32003, "Insufficient permissions")
            task_id = UUID(arguments["task_id"])
            row = await get_agent_task(task_id=task_id, owner_id=principal.user_id)
            if row is None:
                return _error(request_id, -32004, "Task not found")
            result = {
                key: str(value) if key in {"task_id", "agent_connection_id"} else value
                for key, value in row.items()
            }
        else:
            return _error(request_id, -32602, "Unknown tool")
    except (KeyError, ValueError, ValidationError):
        return _error(request_id, -32602, "Invalid tool arguments")
    except HTTPException as exc:
        return _error(request_id, -32000 - exc.status_code, str(exc.detail))

    return _rpc(request_id, {
        "content": [{"type": "text", "text": json.dumps(result, default=str)}],
        "isError": False,
    })
