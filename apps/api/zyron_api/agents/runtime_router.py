"""Task dispatch and agent-side bridge endpoints."""
from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field, field_validator

from zyron_api.agents.permissions import UnknownAgentCapability, permissions_for_capabilities
from zyron_api.agents.service import hash_connection_token
from zyron_api.auth.dependencies import Principal, require_permissions
from zyron_api.auth.rbac import Permission, has_permissions
from zyron_api.persistence.agent_observability import (
    append_agent_task_event, append_owner_task_event,
    list_owner_agent_tasks, list_owner_task_events,
)
from zyron_api.persistence.agent_tasks import (
    cancel_agent_task, claim_agent_task, complete_agent_task,
    create_agent_task, get_agent_task, retry_agent_task,
)
from zyron_api.persistence.agents import list_agent_connections
from zyron_api.persistence.audit import record_audit_event
from zyron_api.persistence.findings import record_pipeline_finding
from zyron_api.persistence.postgres import DatabaseNotConfigured, get_scope_snapshot
from zyron_api.persistence.scans import get_scan
from zyron_api.persistence.vuln_intel import retrieve_finding_knowledge
from zyron_api.persistence.cwe_catalog import search_cwe_weaknesses
from zyron_api.vuln_intel.curated import get_curated_remediation
from zyron_api.policy.scope import ScopeError, enforce_scope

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
        if "provider" in value and value["provider"] not in {"claude-code", "codex", "gemini-cli", "grok", "generic", "generic-mcp"}:
            raise ValueError("Unsupported provider identifier")
        if "error_code" in value and (
            not isinstance(value["error_code"], str)
            or not re.fullmatch(r"[A-Z0-9_]{1,80}", value["error_code"])
        ):
            raise ValueError("error_code must be a safe identifier")
        if "auth_status" in value and value["auth_status"] not in {"authenticated", "unauthenticated", "unparseable", "not_supported"}:
            raise ValueError("Unsupported authentication status")
        return value


class AgentFindingProposal(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    category: str = Field(min_length=2, max_length=100)
    severity: Literal["info", "low", "medium", "high", "critical"]
    title: str = Field(min_length=4, max_length=500)
    target: str = Field(min_length=8, max_length=2048)
    evidence: dict[str, object]
    remediation: str = Field(min_length=4, max_length=4000)

    @field_validator("evidence")
    @classmethod
    def validate_evidence(cls, value: dict[str, object]) -> dict[str, object]:
        def inspect(item: object) -> None:
            if isinstance(item, dict):
                for key, child in item.items():
                    normalized_key = str(key).lower().replace("_", "").replace("-", "")
                    if normalized_key in {
                        "authorization", "cookie", "setcookie", "accesstoken",
                        "refreshtoken", "idtoken", "privatekey", "rawbody",
                        "password", "secret", "apikey", "credential",
                    }:
                        raise ValueError("Evidence contains a credential or raw-body field")
                    inspect(child)
            elif isinstance(item, list):
                for child in item:
                    inspect(child)
        inspect(value)
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
        if len(encoded.encode("utf-8")) > 64_000:
            raise ValueError("Finding evidence exceeds 64 KB")
        return value


async def _ingest_agent_finding_proposals(
    *, task: dict[str, object], output: dict[str, object] | None,
) -> tuple[int, int]:
    """Persist agent claims as potential only; never trust an agent's verification claim."""
    proposals = output.get("findings") if isinstance(output, dict) else None
    if not isinstance(proposals, list) or not proposals:
        return 0, 0
    if len(proposals) > 50 or not task.get("scan_id"):
        return 0, len(proposals) if isinstance(proposals, list) else 0
    owner_id = str(task["owner_id"])
    scan_id = UUID(str(task["scan_id"]))
    scan = await get_scan(scan_id=scan_id, requested_by=owner_id)
    if scan is None or str(scan["scope_snapshot_id"]) != str(task["scope_snapshot_id"]):
        return 0, len(proposals)
    snapshot = await get_scope_snapshot(str(task["scope_snapshot_id"]), owner_id=owner_id)
    if snapshot is None or snapshot.authorization.valid_until <= datetime.now(UTC):
        return 0, len(proposals)
    accepted = rejected = 0
    for raw in proposals:
        try:
            proposal = AgentFindingProposal.model_validate(raw)
            enforce_scope(proposal.target, snapshot)
            cwes = re.findall(r"CWE-[0-9]{1,6}", proposal.category.upper() + " " + proposal.title.upper())
            knowledge = await retrieve_finding_knowledge(
                query=f"{proposal.title} {proposal.category}", cwes=cwes, limit=3,
            )
            evidence = dict(proposal.evidence)
            weaknesses = []
            for cwe_id in cwes[:5]:
                weaknesses.extend(await search_cwe_weaknesses(cwe_id=cwe_id, limit=1))
            if knowledge or weaknesses or cwes:
                related = [
                    {"id": item["canonical_id"], "source": item["source"],
                     "title": item["title"], "severity": item["severity"],
                     "references": item["reference_urls"][:5]}
                    for item in knowledge
                ]
                knowledge_context = {
                    "cwe_definitions": [
                        {"id": item["cwe_id"], "name": item["name"],
                         "description": item["description"][:2000],
                         "source": item["source_url"]}
                        for item in weaknesses
                    ],
                    "curated_remediation": get_curated_remediation(cwes)[:5],
                }
                candidate_evidence = {**evidence, "related_advisories": related,
                                      "knowledge_context": knowledge_context}
                if len(json.dumps(candidate_evidence, ensure_ascii=True).encode("utf-8")) <= 64_000:
                    evidence = candidate_evidence
            inserted = await record_pipeline_finding(
                scan_id=scan_id, agent_id=str(task["agent_connection_id"]),
                category=proposal.category, severity=proposal.severity,
                confidence=0.5, status="potential", title=proposal.title,
                target=proposal.target, evidence=evidence,
                remediation=proposal.remediation,
            )
            accepted += int(inserted)
        except (ValueError, ScopeError):
            rejected += 1
    return accepted, rejected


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
    accepted_findings = rejected_findings = 0
    if row.get("status") == "succeeded" and payload.output is not None:
        try:
            accepted_findings, rejected_findings = await _ingest_agent_finding_proposals(
                task=row, output=payload.output,
            )
        except DatabaseNotConfigured:
            raise HTTPException(status_code=503, detail="Finding persistence is unavailable") from None
    await append_owner_task_event(
        task_id=task_id, owner_id=str(row["owner_id"]), actor_type="agent",
        event_type="output_rejected" if rejected_findings else (
            "completed" if row.get("status") == "succeeded" else "failed"
        ),
        message="Agent task finished" if row.get("status") == "succeeded" else "Agent task failed",
        metadata={"provider": payload.execution_metadata.get("provider", "unknown"),
                  "output_bytes": payload.execution_metadata.get("output_bytes", 0),
                  "findings_created": accepted_findings,
                  "findings_rejected": rejected_findings},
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
            event_type=payload.event_type,
            message={
                "started": "Agent execution started",
                "heartbeat": "Agent heartbeat",
                "progress": "Agent progress update",
                "retry_scheduled": "Agent retry scheduled",
                "provider_auth_failed": "Provider authentication failed",
                "provider_unavailable": "Provider unavailable",
                "output_rejected": "Agent output rejected",
            }[payload.event_type],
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
