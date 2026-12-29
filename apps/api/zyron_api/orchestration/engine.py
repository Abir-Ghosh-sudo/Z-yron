"""Async dependency-aware multi-agent workflow scheduler."""
from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

from zyron_api.orchestration.models import (
    AgentTask,
    TaskResult,
    TaskStatus,
    WorkflowPlan,
    WorkflowState,
)
from zyron_api.orchestration.recovery import decide_retry

AgentExecutor = Callable[[AgentTask, Mapping[str, TaskResult], str], Awaitable[dict[str, Any]]]
StateObserver = Callable[[WorkflowState], Awaitable[None]]


class OrchestrationError(RuntimeError):
    """Raised when a workflow cannot safely progress."""

    error_code = "AGENT_INVALID_OUTPUT"


def _bounded_output(value: dict[str, Any]) -> dict[str, Any]:
    """Require JSON-compatible, detached output and cap one agent response at 1 MiB."""
    try:
        encoded = json.dumps(value, ensure_ascii=True, allow_nan=False, separators=(",", ":"))
    except (TypeError, ValueError, RecursionError) as exc:
        raise OrchestrationError("Agent output must be finite JSON data") from exc
    if len(encoded.encode("utf-8")) > 1_048_576:
        raise OrchestrationError("Agent output exceeds the 1 MiB limit")
    return json.loads(encoded)


class OrchestrationEngine:
    """Run a validated DAG with bounded concurrency, deadlines and retry recovery."""

    def __init__(
        self,
        executors: Mapping[str, AgentExecutor],
        *,
        on_state_change: StateObserver | None = None,
    ) -> None:
        self._executors = dict(executors)
        self._on_state_change = on_state_change

    async def _notify(self, state: WorkflowState) -> None:
        if self._on_state_change is not None:
            await self._on_state_change(state)

    async def run(self, plan: WorkflowPlan) -> WorkflowState:
        state = WorkflowState(plan.workflow_id, plan.scope_snapshot_id)
        tasks = {task.task_id: task for task in plan.tasks}
        attempts = {task_id: 0 for task_id in tasks}
        semaphore = asyncio.Semaphore(plan.max_concurrency)
        pending = set(tasks)
        running: dict[asyncio.Task[TaskResult], str] = {}
        retry_at: dict[str, float] = {}

        async def notify() -> None:
            try:
                await self._notify(state)
            except BaseException:
                active = tuple(running)
                for future in active:
                    future.cancel()
                if active:
                    await asyncio.gather(*active, return_exceptions=True)
                running.clear()
                raise

        async def execute(task: AgentTask) -> TaskResult:
            executor = self._executors.get(task.agent_id)
            if executor is None:
                return TaskResult(
                    task.task_id, task.agent_id, TaskStatus.FAILED,
                    attempts[task.task_id], error_code="AGENT_UNAVAILABLE",
                )
            if task.approval_required:
                return TaskResult(
                    task.task_id, task.agent_id, TaskStatus.FAILED,
                    attempts[task.task_id], error_code="APPROVAL_REQUIRED",
                )
            started = time.monotonic()
            async with semaphore:
                try:
                    output = await asyncio.wait_for(
                        executor(task, dict(state.results), plan.scope_snapshot_id),
                        timeout=task.timeout_seconds,
                    )
                    if not isinstance(output, dict):
                        raise OrchestrationError("Agent output must be an object")
                    output = _bounded_output(output)
                    return TaskResult(
                        task.task_id, task.agent_id, TaskStatus.SUCCEEDED,
                        attempts[task.task_id], output=output,
                        duration_ms=int((time.monotonic() - started) * 1000),
                    )
                except TimeoutError:
                    code = "AGENT_TIMEOUT"
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    code = getattr(exc, "error_code", "AGENT_ERROR")
                    if not isinstance(code, str):
                        code = "AGENT_ERROR"
                return TaskResult(
                    task.task_id, task.agent_id, TaskStatus.FAILED,
                    attempts[task.task_id], error_code=code[:80],
                    duration_ms=int((time.monotonic() - started) * 1000),
                )

        while pending or running:
            if state.cancelled:
                for future in running:
                    future.cancel()
                await asyncio.gather(*running, return_exceptions=True)
                for task_id in pending:
                    task = tasks[task_id]
                    state.results[task_id] = TaskResult(
                        task_id, task.agent_id, TaskStatus.CANCELLED, attempts[task_id]
                    )
                    state.events.append({"event": "task.cancelled", "task_id": task_id})
                await notify()
                break

            progress = False
            now = time.monotonic()
            for task_id in sorted(tuple(pending)):
                task = tasks[task_id]
                dependency_results = [state.results.get(dep) for dep in task.depends_on]
                failed_dependency = any(
                    result and result.status in {
                        TaskStatus.FAILED, TaskStatus.BLOCKED, TaskStatus.CANCELLED
                    }
                    for result in dependency_results
                )
                if failed_dependency:
                    state.results[task_id] = TaskResult(
                        task_id, task.agent_id, TaskStatus.BLOCKED,
                        attempts[task_id], error_code="DEPENDENCY_FAILED",
                    )
                    pending.remove(task_id)
                    state.events.append({
                        "event": "task.blocked", "task_id": task_id,
                        "error_code": "DEPENDENCY_FAILED",
                    })
                    await self._notify(state)
                    progress = True
                    continue
                dependencies_succeeded = all(
                    result and result.status == TaskStatus.SUCCEEDED
                    for result in dependency_results
                )
                if not dependencies_succeeded or retry_at.get(task_id, 0) > now:
                    continue

                attempts[task_id] += 1
                state.events.append({
                    "event": "task.started",
                    "task_id": task_id,
                    "agent_id": task.agent_id,
                    "attempt": attempts[task_id],
                })
                await self._notify(state)
                future = asyncio.create_task(execute(task))
                running[future] = task_id
                pending.remove(task_id)
                progress = True
                if len(running) >= plan.max_concurrency:
                    break

            if running:
                try:
                    done, _ = await asyncio.wait(
                        running, timeout=0.25, return_when=asyncio.FIRST_COMPLETED
                    )
                except asyncio.CancelledError:
                    # A caller shutdown/cancellation must not orphan live agent tasks.
                    for active in running:
                        active.cancel()
                    await asyncio.gather(*running, return_exceptions=True)
                    running.clear()
                    raise
                for future in done:
                    task_id = running.pop(future)
                    result = await future
                    if result.status == TaskStatus.SUCCEEDED:
                        state.results[task_id] = result
                        state.events.append({
                            "event": "task.succeeded",
                            "task_id": task_id,
                            "attempt": result.attempt,
                        })
                        await self._notify(state)
                    else:
                        decision = decide_retry(
                            error_code=result.error_code or "AGENT_ERROR",
                            attempt=attempts[task_id],
                            max_attempts=tasks[task_id].max_attempts,
                        )
                        if decision.retry:
                            pending.add(task_id)
                            retry_at[task_id] = time.monotonic() + decision.delay_seconds
                            state.events.append({
                                "event": "task.retry_scheduled",
                                "task_id": task_id,
                                "attempt": result.attempt,
                                "delay_seconds": decision.delay_seconds,
                                "error_code": result.error_code,
                            })
                            await self._notify(state)
                        else:
                            state.results[task_id] = result
                            state.events.append({
                                "event": "task.failed",
                                "task_id": task_id,
                                "attempt": result.attempt,
                                "error_code": decision.terminal_code,
                            })
                            await self._notify(state)
                continue

            if pending and not progress:
                eligible_retries = [
                    retry_at[task_id]
                    for task_id in pending
                    if task_id in retry_at
                    and all(
                        state.results.get(dependency)
                        and state.results[dependency].status == TaskStatus.SUCCEEDED
                        for dependency in tasks[task_id].depends_on
                    )
                ]
                if eligible_retries:
                    future_retry = min(eligible_retries)
                    if future_retry > now:
                        await asyncio.sleep(min(future_retry - now, 1.0))
                        continue
                raise OrchestrationError(
                    f"Workflow stalled with unresolved tasks: {sorted(pending)}"
                )

        state.events.append({
            "event": "workflow.completed",
            "workflow_id": plan.workflow_id,
            "succeeded": sum(r.status == TaskStatus.SUCCEEDED for r in state.results.values()),
            "failed": sum(r.status == TaskStatus.FAILED for r in state.results.values()),
            "blocked": sum(r.status == TaskStatus.BLOCKED for r in state.results.values()),
        })
        await self._notify(state)
        return state
