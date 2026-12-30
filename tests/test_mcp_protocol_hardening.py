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
