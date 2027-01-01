import pytest

from zyron_api.agents.mcp_server import (
    _MAX_MCP_BODY_BYTES,
    _MCP_PROTOCOL_VERSION,
    _valid_request_id,
    _validate_tool_arguments,
)


@pytest.mark.parametrize("request_id", ["request-1", 0, 42, None])
def test_json_rpc_accepts_string_integer_and_null_ids(request_id):
    assert _valid_request_id(request_id)


@pytest.mark.parametrize("request_id", [True, False, 1.5, [], {}])
def test_json_rpc_rejects_non_standard_ids(request_id):
    assert not _valid_request_id(request_id)


def test_mcp_request_body_limit_is_bounded():
    assert _MAX_MCP_BODY_BYTES == 1_048_576


def test_mcp_protocol_version_is_explicitly_pinned():
    assert _MCP_PROTOCOL_VERSION == "2025-03-26"


def test_mcp_tool_arguments_reject_unknown_and_missing_fields():
    assert _validate_tool_arguments("agent_hub_list_connections", {"limit": 10})
    assert _validate_tool_arguments("agent_hub_list_connections", {})
    assert not _validate_tool_arguments(
        "agent_hub_list_connections", {"limit": 10, "owner_id": "other-user"}
    )
    assert not _validate_tool_arguments(
        "agent_hub_get_task", {"unexpected": "value"}
    )
    assert not _validate_tool_arguments("agent_hub_get_task", {})
    assert _validate_tool_arguments(
        "agent_hub_get_task", {"task_id": "00000000-0000-4000-8000-000000000001"}
    )


def test_mcp_tool_arguments_require_object_and_known_tool():
    assert not _validate_tool_arguments("agent_hub_get_task", [])
    assert not _validate_tool_arguments("not-a-tool", {})
    assert not _validate_tool_arguments(None, {})


def test_external_mcp_schema_validator_rejects_unknown_fields_and_wrong_types():
    from zyron_cli.mcp_client import validate_tool_arguments
    schema = {
        "type": "object", "required": ["path"],
        "properties": {
            "path": {"type": "string", "minLength": 1, "maxLength": 100},
            "limit": {"type": "integer", "minimum": 1, "maximum": 20},
        },
        "additionalProperties": False,
    }
    assert validate_tool_arguments(schema, {"path": "src/main.py", "limit": 5})
    assert not validate_tool_arguments(schema, {"path": "src/main.py", "limit": True})
    assert not validate_tool_arguments(schema, {"path": "src/main.py", "owner": "other"})
    assert not validate_tool_arguments(schema, {"limit": 5})


@pytest.mark.asyncio
async def test_external_mcp_client_blocks_destructive_tool_without_opt_in():
    from zyron_cli.mcp_client import MCPHTTPClient
    client = MCPHTTPClient("http://127.0.0.1:8080/mcp")
    async def list_tools():
        return [{
            "name": "delete_project",
            "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
            "annotations": {"destructiveHint": True, "readOnlyHint": False},
        }]
    async def rpc(method, params=None):
        return {"content": [{"type": "text", "text": "ok"}]}
    client.list_tools = list_tools
    client._rpc = rpc
    with pytest.raises(PermissionError):
        await client.call_tool("delete_project", {}, ["mcp_tools"])
    result = await client.call_tool(
        "delete_project", {}, ["mcp_tools"], allow_destructive=True,
    )
    assert result["content"][0]["text"] == "ok"
    await client.close()
