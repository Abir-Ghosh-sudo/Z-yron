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


@pytest.mark.asyncio
async def test_mcp_initialize_returns_protocol_version_and_server_info():
    import json

    from starlette.requests import Request
    from starlette.responses import Response

    from zyron_api.agents.mcp_server import mcp_http
    from zyron_api.auth.dependencies import Principal
    from zyron_api.auth.rbac import Role

    body = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "zyron-test-client", "version": "1.0.0"},
        },
    }).encode()

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    request = Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/mcp",
            "headers": [(b"content-type", b"application/json")],
            "query_string": b"",
            "server": ("test", 80),
            "client": ("test", 1234),
            "scheme": "http",
        },
        receive,
    )
    response = Response()
    result = await mcp_http(
        request,
        response,
        Principal(user_id="owner-1", role=Role.OWNER),
    )
    assert result["result"]["protocolVersion"] == "2025-03-26"
    assert result["result"]["serverInfo"]["name"] == "zyron-universal-agent-hub"
    assert response.headers["MCP-Protocol-Version"] == "2025-03-26"


def test_mcp_route_disables_implicit_response_model_generation():
    from zyron_api.agents.mcp_server import router

    route = next(route for route in router.routes if getattr(route, "path", None) == "/mcp")
    assert route.response_model is None



def test_cli_sandbox_profile_is_minimal_and_does_not_mount_host_home():
    from zyron_cli.agent_bridge import _sandbox_argv

    argv = _sandbox_argv("/usr/bin/echo", ["hello"], "generic")
    assert "--unshare-pid" in argv
    assert "--unshare-ipc" in argv
    assert ["--ro-bind", "/usr", "/usr"] == [
        argv[index:index + 3] for index, value in enumerate(argv[:-2]) if value == "--ro-bind"
    ][0]
    from pathlib import Path

    assert not any(value.startswith(str(Path.home())) for value in argv)
    assert "/var/run/docker.sock" not in argv
    assert "--dir" in argv and "/etc" in argv


@pytest.mark.asyncio
async def test_cli_bridge_does_not_forward_zyron_connection_token_to_provider(monkeypatch):
    import sys

    from zyron_cli.agent_bridge import _run_command

    monkeypatch.setenv("ZYRON_AGENT_TOKEN", "secret-agent-token")
    result = await _run_command(
        sys.executable,
        ["-c", "import json,os; print(json.dumps({'token':os.getenv('ZYRON_AGENT_TOKEN')}))"],
        "task",
        5,
    )
    assert result == {"token": None}


@pytest.mark.asyncio
async def test_read_task_is_read_only_and_does_not_emit_cancelled_event(monkeypatch):
    from uuid import UUID

    from zyron_api.agents import runtime_router
    from zyron_api.auth.dependencies import Principal
    from zyron_api.auth.rbac import Role

    task_id = UUID("00000000-0000-4000-8000-000000000099")
    row = {
        "task_id": task_id,
        "owner_id": "owner-1",
        "status": "running",
        "scope_snapshot_id": "scope-snapshot-01",
    }
    calls = []

    async def fake_get_agent_task(*, task_id, owner_id):
        assert task_id == task_id_value
        assert owner_id == "owner-1"
        return row

    async def fake_append_owner_task_event(**kwargs):
        calls.append(kwargs)

    task_id_value = task_id
    monkeypatch.setattr(runtime_router, "get_agent_task", fake_get_agent_task)
    monkeypatch.setattr(runtime_router, "append_owner_task_event", fake_append_owner_task_event)

    result = await runtime_router.read_task(
        task_id=task_id,
        principal=Principal(user_id="owner-1", role=Role.OWNER),
    )

    assert result["status"] == "running"
    assert calls == []
