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
    create_agent_task, get_agent_task,
)
from zyron_api.persistence.audit import record_audit_event
from zyron_api.persistence.postgres import DatabaseNotConfigured, get_scope_snapshot

router = APIRouter(prefix="/api/v1/agent-hub", tags=["agent-execution"])


class TaskDispatch(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    scope_snapshot_id: str = Field(min_length=8, max_length=100)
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
    return _task(row)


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
