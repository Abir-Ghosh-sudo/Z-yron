"""Typed, bounded contracts for multi-agent workflows."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any


class TaskStatus(StrEnum):
    PENDING = "pending"
    READY = "ready"
    RUNNING = "running"
    RETRY_WAIT = "retry_wait"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    BLOCKED = "blocked"
    CANCELLED = "cancelled"


@dataclass(frozen=True, slots=True)
class AgentTask:
    task_id: str
    agent_id: str
    objective: str
    depends_on: tuple[str, ...] = ()
    required_capabilities: tuple[str, ...] = ()
    timeout_seconds: float = 120.0
    max_attempts: int = 3
    approval_required: bool = False

    def __post_init__(self) -> None:
        if not self.task_id or len(self.task_id) > 100:
            raise ValueError("task_id must contain 1 to 100 characters")
        if not self.agent_id or len(self.agent_id) > 80:
            raise ValueError("agent_id must contain 1 to 80 characters")
        if not self.objective.strip() or len(self.objective) > 4000:
            raise ValueError("objective must contain 1 to 4000 characters")
        if self.task_id in self.depends_on or len(set(self.depends_on)) != len(self.depends_on):
            raise ValueError("task dependencies must be unique and cannot include itself")
        if not 1 <= self.timeout_seconds <= 900:
            raise ValueError("timeout_seconds must be between 1 and 900")
        if not 1 <= self.max_attempts <= 5:
            raise ValueError("max_attempts must be between 1 and 5")


@dataclass(frozen=True, slots=True)
class WorkflowPlan:
    workflow_id: str
    owner_id: str
    scope_snapshot_id: str
    tasks: tuple[AgentTask, ...]
    max_concurrency: int = 4
    allow_partial_results: bool = True

    def __post_init__(self) -> None:
        if not self.workflow_id or not self.owner_id or not self.scope_snapshot_id:
            raise ValueError("workflow identity and immutable scope snapshot are required")
        if not 1 <= self.max_concurrency <= 16:
            raise ValueError("max_concurrency must be between 1 and 16")
        ids = [task.task_id for task in self.tasks]
        if not ids or len(ids) != len(set(ids)):
            raise ValueError("workflow must contain unique tasks")
        known = set(ids)
        if any(set(task.depends_on) - known for task in self.tasks):
            raise ValueError("workflow contains an unknown dependency")
        _assert_acyclic(self.tasks)


def _assert_acyclic(tasks: tuple[AgentTask, ...]) -> None:
    graph = {task.task_id: set(task.depends_on) for task in tasks}
    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(node: str) -> None:
        if node in visiting:
            raise ValueError("workflow dependency graph contains a cycle")
        if node in visited:
            return
        visiting.add(node)
        for parent in graph[node]:
            visit(parent)
        visiting.remove(node)
        visited.add(node)

    for node in graph:
        visit(node)


@dataclass(frozen=True, slots=True)
class TaskResult:
    task_id: str
    agent_id: str
    status: TaskStatus
    attempt: int
    output: dict[str, Any] = field(default_factory=dict)
    error_code: str | None = None
    duration_ms: int = 0


@dataclass(slots=True)
class WorkflowState:
    workflow_id: str
    scope_snapshot_id: str
    results: dict[str, TaskResult] = field(default_factory=dict)
    events: list[dict[str, Any]] = field(default_factory=list)
    cancelled: bool = False
