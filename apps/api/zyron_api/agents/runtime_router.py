"""Task dispatch and agent-side bridge endpoints."""
from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field, field_validator

from zyron_api.agents.service import hash_connection_token
from zyron_api.auth.dependencies import Principal, require_permissions
from zyron_api.auth.rbac import Permission, has_permissions
from zyron_api.agents.permissions import UnknownAgentCapability, permissions_for_capabilities
from zyron_api.persistence.agent_tasks import (
    cancel_agent_task, claim_agent_task, complete_agent_task,
    create_agent_task, get_agent_task, retry_agent_task,
)
from zyron_api.persistence.agent_observability import (
    append_agent_task_event, append_owner_task_event,
    list_owner_agent_tasks, list_owner_task_events,
)
from zyron_api.persistence.agents import list_agent_connections
from zyron_api.persistence.audit import record_audit_event
from zyron_api.persistence.postgres import DatabaseNotConfigured, get_scope_snapshot

router = APIRouter(prefix="/api/v1/agent-hub", tags=["agent-execution"])


class TaskDispatch(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    scope_snapshot_id: str = Field(min_length=8, max_length=100)
    scan_id: UUID | None = None
    objective: str = Field(min_length=1, max_length=4000)
    required_capabilities: list[str] = Field(default_factory=list, max_length=32)
    max_attempts: int = Field(default=2, ge=1, le=5)
    approval_confirmed: bool = False

    @field_validator("required_capabilities")
    @classmethod
    def validate_capabilities(cls, values: list[str]) -> list[str]:
        normalized = sorted({value.strip().lower() for value in values})
        if any(not re.fullmatch(r"[a-z0-9_-]{1,64}", value) for value in normalized):
            raise ValueError("Capabilities must be short identifiers")
        return normalized


class TaskEventInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    event_type: str = Field(pattern=r"^(started|heartbeat|progress|retry_scheduled|provider_auth_failed|provider_unavailable|output_rejected)$")
    message: str = Field(default="", max_length=240)
    metadata: dict[str, object] = Field(default_factory=dict)

    @field_validator("metadata")
    @classmethod
    def validate_event_metadata(cls, value: dict[str, object]) -> dict[str, object]:
        allowed = {"provider", "duration_ms", "output_bytes", "attempt", "error_code", "retry_in_seconds", "exit_code", "auth_status"}
        if set(value) - allowed:
            raise ValueError("Unsupported task event metadata field")
        if len(json.dumps(value, ensure_ascii=True, allow_nan=False)) > 4096:
            raise ValueError("Task event metadata exceeds 4 KiB")
        for key in ("duration_ms", "output_bytes", "attempt", "retry_in_seconds", "exit_code"):
            if key in value and (not isinstance(value[key], int) or isinstance(value[key], bool) or value[key] < 0):
                raise ValueError(f"{key} must be a non-negative integer")
        for key in ("provider", "error_code", "auth_status"):
            if key in value and (not isinstance(value[key], str) or len(value[key]) > 80):
                raise ValueError(f"{key} must be a short string")
        return value


class TaskCompletion(BaseModel):
    model_config = ConfigDict(extra="forbid")
    output: dict[str, object] | None = None
    error_code: str | None = Field(default=None, pattern=r"^[A-Z0-9_]{1,80}$")
    provider_session_id: str | None = Field(default=None, max_length=256)
    execution_metadata: dict[str, object] = Field(default_factory=dict)

    @field_validator("execution_metadata")
    @classmethod
    def validate_execution_metadata(cls, value: dict[str, object]) -> dict[str, object]:
        allowed = {"provider", "duration_ms", "output_bytes", "usage", "usage_available", "session_id"}
        if set(value) - allowed:
            raise ValueError("Unsupported execution metadata field")
        if len(json.dumps(value, ensure_ascii=True, allow_nan=False)) > 8192:
            raise ValueError("Execution metadata exceeds 8 KiB")
        return value


def _task(row: dict[str, object]) -> dict[str, object]:
    result = dict(row)
    for key in ("task_id", "agent_connection_id", "session_id"):
        if result.get(key) is not None:
            result[key] = str(result[key])
    if "output_json" in result and result["output_json"] is not None:
        result["output"] = result.pop("output_json")
    return result


def _agent_token(value: str) -> str:
    if len(value) < 20 or len(value) > 256:
        raise HTTPException(status_code=401, detail="Agent token required")
    return hash_connection_token(value)


@router.post("/connections/{connection_id}/tasks", status_code=status.HTTP_202_ACCEPTED)
async def dispatch_task(
    connection_id: UUID,
    payload: TaskDispatch,
    principal: Principal = Depends(require_permissions(Permission.AGENT_MANAGE)),
) -> dict[str, object]:
    """Queue a bounded task after explicit owner approval and scope validation."""
    if not payload.approval_confirmed:
        raise HTTPException(status_code=403, detail="Explicit task approval is required")
    try:
        required_permissions = permissions_for_capabilities(payload.required_capabilities)
    except UnknownAgentCapability as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    if not has_permissions(principal.role, required_permissions):
        raise HTTPException(status_code=403, detail="Owner role lacks permissions required by agent capabilities")
    try:
        snapshot = await get_scope_snapshot(payload.scope_snapshot_id, owner_id=principal.user_id)
        if snapshot is None:
            raise HTTPException(status_code=404, detail="Authorized scope snapshot not found")
        if snapshot.authorization.valid_until <= datetime.now(UTC):
            raise HTTPException(status_code=403, detail="Authorization for this scope snapshot has expired")
        row = await create_agent_task(
            owner_id=principal.user_id, connection_id=connection_id,
            scope_snapshot_id=payload.scope_snapshot_id, objective=payload.objective,
            required_capabilities=payload.required_capabilities,
            max_attempts=payload.max_attempts,
            scan_id=payload.scan_id,
        )
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Agent Hub persistence is unavailable") from None
    if row is None:
        raise HTTPException(status_code=409, detail="Agent is unavailable or lacks required capabilities")
    await record_audit_event(
        actor_id=principal.user_id, action="agent.task.dispatch",
        resource_type="agent_task", resource_id=str(row["task_id"]),
        outcome="allowed", details={
            "connection_id": str(connection_id),
            "scope_snapshot_id": payload.scope_snapshot_id,
        },
    )
    await append_owner_task_event(
        task_id=row["task_id"], owner_id=principal.user_id, actor_type="owner",
        event_type="dispatched", message="Task approved and queued",
        metadata={"attempt": 0},
    )
    return _task(row)


@router.get("/bridge/tasks/next")
async def claim_task(
    x_agent_token: str = Header(default="", alias="X-Agent-Token", max_length=256),
) -> dict[str, object]:
    """Claim the next task for this agent; an expiring lease supports crash recovery."""
    try:
        row = await claim_agent_task(token_hash=_agent_token(x_agent_token))
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Agent Hub persistence is unavailable") from None
    if row:
        await append_owner_task_event(
            task_id=row["task_id"], owner_id=str(row["owner_id"]), actor_type="agent",
            event_type="claimed", message="Agent claimed task lease",
            metadata={"attempt": row.get("attempt", 0)},
        )
    return {"task": _task(row) if row else None, "lease_seconds": 960}


@router.post("/bridge/tasks/{task_id}/complete")
async def complete_task(
    task_id: UUID,
    payload: TaskCompletion,
    x_agent_token: str = Header(default="", alias="X-Agent-Token", max_length=256),
) -> dict[str, object]:
    """Complete only a currently leased task owned by the authenticated agent token."""
    if payload.output is not None:
        try:
            encoded = json.dumps(payload.output, ensure_ascii=True, allow_nan=False)
        except (TypeError, ValueError, RecursionError):
            raise HTTPException(status_code=422, detail="Output must be finite JSON") from None
        if len(encoded.encode("utf-8")) > 1_048_576:
            raise HTTPException(status_code=413, detail="Agent output exceeds 1 MiB")
    if payload.output is None and payload.error_code is None:
        raise HTTPException(status_code=422, detail="Provide output or an error code")
    try:
        row = await complete_agent_task(
            token_hash=_agent_token(x_agent_token), task_id=task_id,
            output=payload.output, error_code=payload.error_code,
            provider_session_id=payload.provider_session_id,
            execution_metadata=payload.execution_metadata,
        )
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Agent Hub persistence is unavailable") from None
    if row is None:
        raise HTTPException(status_code=409, detail="Task lease expired, revoked, or task is not running")
    await append_owner_task_event(
        task_id=task_id, owner_id=str(row["owner_id"]), actor_type="agent",
        event_type="completed" if row.get("status") == "succeeded" else "failed",
        message="Agent task finished" if row.get("status") == "succeeded" else "Agent task failed",
        metadata={"provider": payload.execution_metadata.get("provider", "unknown"),
                  "output_bytes": payload.execution_metadata.get("output_bytes", 0)},
    )
    return _task(row)


@router.post("/bridge/tasks/{task_id}/events", status_code=status.HTTP_201_CREATED)
async def write_task_event(
    task_id: UUID,
    payload: TaskEventInput,
    x_agent_token: str = Header(default="", alias="X-Agent-Token", max_length=256),
) -> dict[str, object]:
    try:
        row = await append_agent_task_event(
            task_id=task_id, token_hash=_agent_token(x_agent_token),
            event_type=payload.event_type, message=payload.message,
            metadata=payload.metadata,
        )
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Agent Hub persistence is unavailable") from None
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    if row is None:
        raise HTTPException(status_code=409, detail="Task lease expired or agent is not authorized")
    return {key: str(value) if key in {"task_id", "created_at"} else value for key, value in row.items()}


@router.get("/dashboard")
async def agent_dashboard(
    limit: int = 50,
    principal: Principal = Depends(require_permissions(Permission.AGENT_READ)),
) -> dict[str, object]:
    if not 1 <= limit <= 100:
        raise HTTPException(status_code=422, detail="limit must be between 1 and 100")
    try:
        connections = await list_agent_connections(owner_id=principal.user_id, limit=limit)
        tasks = await list_owner_agent_tasks(owner_id=principal.user_id, limit=limit)
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Agent Hub persistence is unavailable") from None
    return {"connections": connections, "tasks": [_task(item) for item in tasks]}


@router.get("/tasks")
async def list_tasks(
    limit: int = 50,
    principal: Principal = Depends(require_permissions(Permission.AGENT_READ)),
) -> dict[str, object]:
    if not 1 <= limit <= 100:
        raise HTTPException(status_code=422, detail="limit must be between 1 and 100")
    try:
        rows = await list_owner_agent_tasks(owner_id=principal.user_id, limit=limit)
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Agent Hub persistence is unavailable") from None
    return {"tasks": [_task(item) for item in rows]}


@router.get("/tasks/{task_id}/events")
async def read_task_events(
    task_id: UUID,
    after_event_id: int = 0,
    limit: int = 100,
    principal: Principal = Depends(require_permissions(Permission.AGENT_READ)),
) -> dict[str, object]:
    if after_event_id < 0 or not 1 <= limit <= 200:
        raise HTTPException(status_code=422, detail="Invalid event cursor or limit")
    try:
        task = await get_agent_task(task_id=task_id, owner_id=principal.user_id)
        if task is None:
            raise HTTPException(status_code=404, detail="Task not found")
        events = await list_owner_task_events(
            task_id=task_id, owner_id=principal.user_id,
            after_event_id=after_event_id, limit=limit,
        )
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Agent Hub persistence is unavailable") from None
    return {"events": [
        {key: str(value) if key in {"task_id", "created_at"} else value for key, value in event.items()}
        for event in events
    ]}


@router.get("/tasks/{task_id}")
async def read_task(
    task_id: UUID,
    principal: Principal = Depends(require_permissions(Permission.AGENT_READ)),
) -> dict[str, object]:
    try:
        row = await get_agent_task(task_id=task_id, owner_id=principal.user_id)
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Agent Hub persistence is unavailable") from None
    if row is None:
        raise HTTPException(status_code=404, detail="Task not found")
    await append_owner_task_event(
        task_id=task_id, owner_id=principal.user_id, actor_type="owner",
        event_type="cancelled", message="Task cancelled by owner",
    )
    return _task(row)


@router.post("/tasks/{task_id}/retry", status_code=status.HTTP_202_ACCEPTED)
async def retry_task(
    task_id: UUID,
    principal: Principal = Depends(require_permissions(Permission.AGENT_MANAGE)),
) -> dict[str, object]:
    """Explicitly retry a failed task after rechecking the original authorization window."""
    try:
        existing = await get_agent_task(task_id=task_id, owner_id=principal.user_id)
        if existing is None:
            raise HTTPException(status_code=404, detail="Task not found")
        snapshot = await get_scope_snapshot(existing["scope_snapshot_id"], owner_id=principal.user_id)
        if snapshot is None or snapshot.authorization.valid_until <= datetime.now(UTC):
            raise HTTPException(status_code=403, detail="Original scope authorization is missing or expired")
        row = await retry_agent_task(task_id=task_id, owner_id=principal.user_id)
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Agent Hub persistence is unavailable") from None
    if row is None:
        raise HTTPException(status_code=409, detail="Task is not retryable or its agent is offline")
    await append_owner_task_event(
        task_id=task_id, owner_id=principal.user_id, actor_type="owner",
        event_type="retry_scheduled", message="Owner explicitly requeued failed task",
        metadata={"attempt": row.get("attempt", 0), "max_attempts": row.get("max_attempts", 0)},
    )
    await record_audit_event(
        actor_id=principal.user_id, action="agent.task.retry",
        resource_type="agent_task", resource_id=str(task_id),
        outcome="allowed", details={"attempt": row.get("attempt", 0)},
    )
    return _task(row)


@router.delete("/tasks/{task_id}")
async def cancel_task(
    task_id: UUID,
    principal: Principal = Depends(require_permissions(Permission.AGENT_MANAGE)),
) -> dict[str, object]:
    try:
        row = await cancel_agent_task(task_id=task_id, owner_id=principal.user_id)
    except DatabaseNotConfigured:
        raise HTTPException(status_code=503, detail="Agent Hub persistence is unavailable") from None
    if row is None:
        raise HTTPException(status_code=404, detail="Task not found or already terminal")
    return _task(row)
