import sys

import pytest
from pydantic import ValidationError

from zyron_api.agents.mcp_server import _TOOLS
from zyron_api.agents.runtime_router import TaskCompletion, TaskDispatch
from zyron_api.agents.workflows_router import WorkflowExecuteRequest


def test_mcp_server_exposes_live_agent_hub_tools():
    names = {tool["name"] for tool in _TOOLS}
    assert names == {
        "agent_hub_list_connections",
        "agent_hub_dispatch_task",
        "agent_hub_execute_workflow",
        "agent_hub_get_task",
    }


def test_task_dispatch_contract_is_bounded_and_rejects_extra_fields():
    payload = TaskDispatch(
        scope_snapshot_id="scope-snapshot-01",
        objective="Review the approved application's authentication flow",
        required_capabilities=["reasoning"],
        max_attempts=3,
    )
    assert payload.max_attempts == 3
    assert payload.approval_confirmed is False
    with pytest.raises(ValidationError):
        TaskDispatch(
            scope_snapshot_id="scope-snapshot-01",
            objective="do work",
            untrusted_override="true",
        )


def test_agent_completion_rejects_non_object_output():
    with pytest.raises(ValidationError):
        TaskCompletion(output=["not", "an", "object"])


def test_workflow_contract_requires_bounded_task_list():
    payload = WorkflowExecuteRequest.model_validate({
        "scope_snapshot_id": "scope-snapshot-01",
        "tasks": [{
            "task_id": "recon",
            "connection_id": "00000000-0000-4000-8000-000000000001",
            "objective": "Inventory the authorized host",
        }],
    })
    assert len(payload.tasks) == 1
    with pytest.raises(ValidationError):
        WorkflowExecuteRequest(
            scope_snapshot_id="scope-snapshot-01",
            tasks=[],
        )


@pytest.mark.asyncio
async def test_cli_bridge_invokes_explicit_argv_and_returns_output():
    from zyron_cli.agent_bridge import _run_command

    result = await _run_command(
        sys.executable,
        ["-c", "import json,sys; print(json.dumps({'received':sys.stdin.read()}))"],
        "task payload",
        5,
    )
    assert result == {"received": "task payload"}


@pytest.mark.asyncio
async def test_cli_bridge_reports_missing_executable():
    from zyron_cli.agent_bridge import _run_command

    result = await _run_command(
        "zyron-command-that-does-not-exist-7b1f",
        [],
        "task",
        5,
    )
    assert result == {"error_code": "CLI_NOT_FOUND"}
