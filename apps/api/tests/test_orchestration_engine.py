"""Regression tests for bounded multi-agent workflow scheduling."""
from __future__ import annotations

import asyncio

import pytest

from zyron_api.orchestration.engine import OrchestrationEngine
from zyron_api.orchestration.models import AgentTask, TaskStatus, WorkflowPlan


def _plan(tasks: tuple[AgentTask, ...]) -> WorkflowPlan:
    return WorkflowPlan(
        workflow_id="workflow-test",
        owner_id="owner-test",
        scope_snapshot_id="scope-test-0001",
        tasks=tasks,
        max_concurrency=2,
    )


def test_workflow_plan_rejects_dependency_cycles() -> None:
    with pytest.raises(ValueError, match="cycle"):
        _plan((
            AgentTask("a", "agent-a", "first", depends_on=("b",)),
            AgentTask("b", "agent-b", "second", depends_on=("a",)),
        ))


def test_workflow_plan_rejects_unknown_dependencies() -> None:
    with pytest.raises(ValueError, match="unknown dependency"):
        _plan((AgentTask("a", "agent-a", "first", depends_on=("missing",)),))


def test_engine_runs_dependencies_in_order_and_passes_upstream_results() -> None:
    async def scenario() -> None:
        observed: list[str] = []

        async def execute(task, results, scope_id):
            observed.append(task.task_id)
            assert scope_id == "scope-test-0001"
            if task.task_id == "b":
                assert results["a"].output == {"ready": True}
            return {"ready": True}

        state = await OrchestrationEngine({"agent-a": execute, "agent-b": execute}).run(
            _plan((
                AgentTask("a", "agent-a", "first"),
                AgentTask("b", "agent-b", "second", depends_on=("a",)),
            ))
        )
        assert observed == ["a", "b"]
        assert all(result.status == TaskStatus.SUCCEEDED for result in state.results.values())

    asyncio.run(scenario())


def test_engine_times_out_agent_and_records_terminal_failure() -> None:
    async def scenario() -> None:
        async def slow(task, results, scope_id):
            await asyncio.sleep(0.05)
            return {"unexpected": True}

        state = await OrchestrationEngine({"agent-a": slow}).run(
            _plan((AgentTask("a", "agent-a", "slow task", timeout_seconds=1,
                             max_attempts=1),))
        )
        assert state.results["a"].status == TaskStatus.FAILED
        assert state.results["a"].error_code == "AGENT_TIMEOUT"

    asyncio.run(scenario())


def test_engine_blocks_dependents_after_failed_prerequisite() -> None:
    async def scenario() -> None:
        async def fail(task, results, scope_id):
            raise RuntimeError("private details must not leak")

        async def should_not_run(task, results, scope_id):
            raise AssertionError("blocked dependent was executed")

        state = await OrchestrationEngine({
            "agent-a": fail,
            "agent-b": should_not_run,
        }).run(_plan((
            AgentTask("a", "agent-a", "first", max_attempts=1),
            AgentTask("b", "agent-b", "second", depends_on=("a",,), max_attempts=1),
        )))
        assert state.results["a"].status == TaskStatus.FAILED
        assert state.results["a"].error_code == "AGENT_ERROR"
        assert state.results["b"].status == TaskStatus.BLOCKED

    asyncio.run(scenario())
