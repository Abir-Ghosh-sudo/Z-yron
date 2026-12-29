import asyncio

import pytest

from zyron_api.orchestration.collaboration import merge_agent_findings
from zyron_api.orchestration.engine import OrchestrationEngine
from zyron_api.orchestration.models import AgentTask, TaskStatus, WorkflowPlan
from zyron_api.orchestration.recovery import decide_retry


def plan(tasks, concurrency=3):
    return WorkflowPlan("wf-test", "owner-1", "scope-snapshot-1", tuple(tasks), concurrency)


@pytest.mark.asyncio
async def test_scheduler_runs_dependencies_in_order():
    calls = []

    async def executor(task, results, scope_id):
        calls.append((task.task_id, tuple(sorted(results)), scope_id))
        await asyncio.sleep(0)
        return {"ok": True}

    state = await OrchestrationEngine({
        "planner": executor, "recon": executor, "validator": executor,
    }).run(plan([
        AgentTask("a", "planner", "plan"),
        AgentTask("b", "recon", "recon"),
        AgentTask("c", "validator", "validate", depends_on=("a", "b")),
    ]))
    assert all(item.status == TaskStatus.SUCCEEDED for item in state.results.values())
    assert set(calls[-1][1]) == {"a", "b"}
    assert all(call[2] == "scope-snapshot-1" for call in calls)


@pytest.mark.asyncio
async def test_transient_failure_retries_then_recovers():
    attempts = 0

    async def flaky(task, results, scope_id):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise RuntimeError("temporary")
        return {"recovered": True}

    state = await OrchestrationEngine({"worker": flaky}).run(
        plan([AgentTask("a", "worker", "work", max_attempts=2)])
    )
    assert attempts == 2
    assert state.results["a"].status == TaskStatus.SUCCEEDED
    assert any(event["event"] == "task.retry_scheduled" for event in state.events)


@pytest.mark.asyncio
async def test_failed_dependency_blocks_downstream():
    async def broken(task, results, scope_id):
        raise RuntimeError("failure")

    state = await OrchestrationEngine({"worker": broken}).run(plan([
        AgentTask("a", "worker", "first", max_attempts=1),
        AgentTask("b", "worker", "second", depends_on=("a",)),
    ]))
    assert state.results["a"].status == TaskStatus.FAILED
    assert state.results["b"].status == TaskStatus.BLOCKED


def test_workflow_rejects_cycles_and_unknown_dependencies():
    with pytest.raises(ValueError, match="cycle"):
        plan([
            AgentTask("a", "x", "a", depends_on=("b",)),
            AgentTask("b", "x", "b", depends_on=("a",)),
        ])
    with pytest.raises(ValueError, match="unknown dependency"):
        plan([AgentTask("a", "x", "a", depends_on=("missing",))])


def test_retry_policy_does_not_retry_scope_failures():
    decision = decide_retry(error_code="SCOPE_DENIED", attempt=1, max_attempts=5)
    assert not decision.retry
    assert decision.terminal_code == "SCOPE_DENIED"
    assert decide_retry(
        error_code="AGENT_TIMEOUT", attempt=1, max_attempts=3
    ).delay_seconds == 1


def test_collaboration_deduplicates_and_preserves_provenance():
    findings = merge_agent_findings([
        {"agent_id": "sqli", "findings": [{
            "fingerprint": "fp-1", "title": "SQLi",
            "severity": "medium", "evidence": "unsafe",
        }]},
        {"agent_id": "validator", "findings": [{
            "fingerprint": "fp-1", "title": "SQLi",
            "severity": "high", "evidence": "reproduced",
        }]},
    ])
    assert len(findings) == 1
    assert findings[0]["sources"] == ["sqli", "validator"]
    assert findings[0]["severity"] == "high"
    assert findings[0]["confidence"] == "unverified"


@pytest.mark.asyncio
async def test_retrying_parent_does_not_stall_dependent_task():
    attempts = 0
    completed = []

    async def flaky_parent(task, results, scope_id):
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise RuntimeError("temporary")
        return {"ready": True}

    async def child(task, results, scope_id):
        completed.append(results["parent"].status)
        return {"used_parent": True}

    state = await OrchestrationEngine({
        "parent": flaky_parent,
        "child": child,
    }).run(plan([
        AgentTask("parent", "parent", "prepare", max_attempts=2),
        AgentTask("child", "child", "consume", depends_on=("parent",)),
    ]))
    assert state.results["parent"].status == TaskStatus.SUCCEEDED
    assert state.results["child"].status == TaskStatus.SUCCEEDED
    assert completed == [TaskStatus.SUCCEEDED]

@pytest.mark.asyncio
async def test_engine_persists_state_after_each_task_transition():
    checkpoints = []

    async def executor(task, results, scope_id):
        return {"task": task.task_id}

    async def observer(state):
        checkpoints.append({
            "events": [event["event"] for event in state.events],
            "results": {
                key: value.status.value for key, value in state.results.items()
            },
        })

    state = await OrchestrationEngine(
        {"worker": executor}, on_state_change=observer,
    ).run(plan([
        AgentTask("a", "worker", "first"),
        AgentTask("b", "worker", "second", depends_on=("a",)),
    ]))

    assert state.results["a"].status == TaskStatus.SUCCEEDED
    assert state.results["b"].status == TaskStatus.SUCCEEDED
    assert any("task.started" in item["events"] for item in checkpoints)
    assert any(
        item["results"].get("a") == "succeeded"
        and "task.succeeded" in item["events"]
        for item in checkpoints
    )
    assert any(
        item["results"].get("b") == "succeeded"
        and "workflow.completed" in item["events"]
        for item in checkpoints
    )


@pytest.mark.asyncio
async def test_engine_observer_failure_stops_workflow():
    calls = []

    async def executor(task, results, scope_id):
        calls.append(task.task_id)
        return {"ok": True}

    async def failing_observer(state):
        if any(event["event"] == "task.started" for event in state.events):
            raise RuntimeError("checkpoint unavailable")

    with pytest.raises(RuntimeError, match="checkpoint unavailable"):
        await OrchestrationEngine(
            {"worker": executor}, on_state_change=failing_observer,
        ).run(plan([AgentTask("a", "worker", "first")]))

    assert calls == []

@pytest.mark.asyncio
async def test_checkpoint_failure_cancels_other_running_agents():
    slow_cancelled = asyncio.Event()

    async def executor(task, results, scope_id):
        if task.task_id == "a-fast":
            await asyncio.sleep(0.01)
            return {"ok": True}
        try:
            await asyncio.sleep(5)
            return {"ok": True}
        finally:
            slow_cancelled.set()

    async def observer(state):
        if any(event["event"] == "task.succeeded" for event in state.events):
            raise RuntimeError("durable store unavailable")

    with pytest.raises(RuntimeError, match="durable store unavailable"):
        await OrchestrationEngine(
            {"worker": executor}, on_state_change=observer,
        ).run(plan([
            AgentTask("a-fast", "worker", "fast"),
            AgentTask("b-slow", "worker", "slow"),
        ], concurrency=2))

    assert slow_cancelled.is_set()
