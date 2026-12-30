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
            "additionalProperties": False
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


_MAX_MCP_BODY_BYTES = 1_048_576
_MCP_PROTOCOL_VERSION = "2025-03-26"
_TOOL_SCHEMAS = {tool["name"]: tool["inputSchema"] for tool in _TOOLS}


def _valid_request_id(value: Any) -> bool:
    # JSON-RPC IDs may be strings or integers. Booleans are integers in Python,
    # but are not valid JSON-RPC request identifiers.
    return value is None or isinstance(value, str) or (
        isinstance(value, int) and not isinstance(value, bool)
    )


def _validate_tool_arguments(name: Any, arguments: Any) -> bool:
    if not isinstance(name, str) or not isinstance(arguments, dict):
        return False
    schema = _TOOL_SCHEMAS.get(name)
    if schema is None:
        return False
    properties = schema.get("properties", {})
    required = schema.get("required", [])
    return set(arguments).issubset(properties) and set(required).issubset(arguments)


def _allowed(principal: Principal, permission: Permission) -> bool:
    return has_permissions(principal.role, frozenset({permission}))


@router.post("/mcp", response_model=None)
async def mcp_http(
    request: Request,
    response: Response,
    principal: Principal = Depends(get_current_principal),
) -> Any:
    """MCP Streamable HTTP JSON-RPC endpoint; bearer auth is required per request."""
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > _MAX_MCP_BODY_BYTES:
                raise HTTPException(status_code=413, detail="MCP request body is too large")
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid Content-Length") from None

    chunks: list[bytes] = []
    total = 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > _MAX_MCP_BODY_BYTES:
            raise HTTPException(status_code=413, detail="MCP request body is too large")
        chunks.append(chunk)
    try:
        body = json.loads(b"".join(chunks))
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(status_code=400, detail="Invalid JSON-RPC body") from None

    if (
        not isinstance(body, dict)
        or body.get("jsonrpc") != "2.0"
        or not isinstance(body.get("method"), str)
        or not body["method"].strip()
    ):
        raise HTTPException(status_code=400, detail="Invalid JSON-RPC request")

    request_id = body.get("id")
    has_id = "id" in body
    if has_id and not _valid_request_id(request_id):
        raise HTTPException(status_code=400, detail="Invalid JSON-RPC request id")
    method = body["method"]
    params = body.get("params", {})
    if not isinstance(params, dict):
        if has_id:
            return _error(request_id, -32602, "Invalid params")
        raise HTTPException(status_code=400, detail="Invalid notification params")

    requested_version = request.headers.get("MCP-Protocol-Version")
    if requested_version and requested_version != _MCP_PROTOCOL_VERSION:
        raise HTTPException(status_code=400, detail="Unsupported MCP protocol version")
    response.headers["MCP-Protocol-Version"] = _MCP_PROTOCOL_VERSION

    if method.startswith("notifications/"):
        if has_id or method != "notifications/initialized":
            if has_id:
                return _error(request_id, -32600, "Notifications must not include an id")
            raise HTTPException(status_code=400, detail="Unsupported MCP notification")
        return Response(status_code=202, headers={"MCP-Protocol-Version": _MCP_PROTOCOL_VERSION})
    if not has_id:
        raise HTTPException(status_code=400, detail="JSON-RPC requests require an id")

    if method == "initialize":
        protocol_version = params.get("protocolVersion")
        if protocol_version != _MCP_PROTOCOL_VERSION:
            return _error(request_id, -32602, "Unsupported MCP protocol version")
        if not isinstance(params.get("capabilities", {}), dict):
            return _error(request_id, -32602, "Invalid client capabilities")
        if not isinstance(params.get("clientInfo", {}), dict):
            return _error(request_id, -32602, "Invalid client information")
        return _rpc(request_id, {
            "protocolVersion": _MCP_PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "zyron-universal-agent-hub", "version": "1.0.0"},
        })
    if method == "ping":
        return _rpc(request_id, {})
    if method == "tools/list":
        return _rpc(request_id, {"tools": _TOOLS})
    if method != "tools/call":
        return _error(request_id, -32601, "Method not found")

    if set(params) - {"name", "arguments"} or "name" not in params:
        return _error(request_id, -32602, "Invalid tool call params")
    name = params.get("name")
    arguments = params.get("arguments", {})
    if not _validate_tool_arguments(name, arguments):
        return _error(request_id, -32602, "Invalid tool arguments")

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
    except (KeyError, TypeError, ValueError, ValidationError):
        return _error(request_id, -32602, "Invalid tool arguments")
    except HTTPException as exc:
        return _error(request_id, -32000 - exc.status_code, str(exc.detail))

    return _rpc(request_id, {
        "content": [{"type": "text", "text": json.dumps(result, default=str)}],
        "isError": False,
    })
