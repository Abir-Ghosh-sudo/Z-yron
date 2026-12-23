import pytest
from pydantic import ValidationError

from zyron_api.agents.adapters import get_adapter, list_adapters
from zyron_api.agents.models import AgentRegistration
from zyron_api.agents.service import hash_connection_token, issue_connection_token


def test_registration_normalizes_and_deduplicates_capabilities() -> None:
    payload = AgentRegistration(
        agent_id="claude-code", display_name="Claude Code", protocol="mcp",
        capabilities=["tool_calling", " reasoning ", "tool_calling"],
    )
    assert payload.capabilities == ["reasoning", "tool_calling"]


def test_registration_rejects_unknown_metadata_and_extra_fields() -> None:
    with pytest.raises(ValidationError):
        AgentRegistration(
            agent_id="agent-x", display_name="Agent X", protocol="bridge",
            metadata={"api_key": "must-not-be-accepted"},
        )
    with pytest.raises(ValidationError):
        AgentRegistration(
            agent_id="agent-x", display_name="Agent X", protocol="mcp",
            unexpected="value",
        )


def test_adapter_catalog_is_explicit_and_transport_neutral() -> None:
    assert {item["protocol"] for item in list_adapters()} == {"mcp", "cli", "bridge"}
    assert get_adapter("mcp") is not None
    assert get_adapter("vendor_magic") is None


def test_connection_tokens_are_random_and_only_hashes_are_persisted() -> None:
    token, token_hash = issue_connection_token()
    assert token.startswith("zyr_agent_")
    assert token_hash == hash_connection_token(token)
    assert token != token_hash
    assert len(token_hash) == 64



def test_provider_adapters_build_dedicated_cli_invocations():
    from zyron_cli.provider_adapters import build_invocation, discover_local_capabilities

    assert build_invocation("claude-code", None, [], None) == (
        "claude", ["-p", "--output-format", "json"],
    )
    assert build_invocation("codex", None, [], None) == (
        "codex", ["exec", "--json", "-"],
    )
    assert build_invocation("gemini-cli", None, [], None) == (
        "gemini", ["-p", "--output-format", "json"],
    )
    assert build_invocation("grok", "my-grok-bridge", ["--json"], None) == (
        "my-grok-bridge", ["--json"],
    )
    assert "code" not in discover_local_capabilities("grok")


def test_provider_output_parser_normalizes_claude_and_codex():
    import json

    from zyron_cli.provider_adapters import normalize_provider_output

    claude = normalize_provider_output("claude-code", json.dumps({
        "result": "review complete",
        "session_id": "claude-session-1",
        "usage": {"input_tokens": 12, "output_tokens": 7},
    }))
    assert claude["text"] == "review complete"
    assert claude["session_id"] == "claude-session-1"
    assert claude["usage"] == {"input_tokens": 12, "output_tokens": 7}

    codex = normalize_provider_output("codex", (
        '{"type":"thread.started","thread_id":"codex-session-2"}\\n'
        '{"type":"item.completed","item":{"type":"agent_message","text":"analysis done"}}\\n'
    ))
    assert codex["text"] == "analysis done"
    assert codex["session_id"] == "codex-session-2"


def test_generic_mcp_client_validates_urls_and_discovers_capabilities():
    from zyron_cli.mcp_client import MCPClientError, resolve_capabilities, validate_mcp_url

    assert validate_mcp_url("https://mcp.example.org/mcp") == "https://mcp.example.org/mcp"
    with pytest.raises(MCPClientError):
        validate_mcp_url("http://mcp.example.org/mcp")
    with pytest.raises(MCPClientError):
        validate_mcp_url("https://10.0.0.1/mcp")
    capabilities = resolve_capabilities([
        {"name": "read_file", "description": "Read project source"},
        {"name": "run_test", "description": "Run pytest in sandbox"},
    ])
    assert capabilities == ["code_read", "mcp_tools", "test_execution"]


def test_server_capability_permission_mapping_fails_closed():
    from zyron_api.agents.permissions import (
        UnknownAgentCapability, permissions_for_capabilities,
    )
    from zyron_api.auth.rbac import Permission

    assert permissions_for_capabilities(["code_read"]) == frozenset({Permission.PROJECT_READ})
    with pytest.raises(UnknownAgentCapability):
        permissions_for_capabilities(["admin_everything"])


def test_task_completion_accepts_bounded_observability_metadata():
    from zyron_api.agents.runtime_router import TaskCompletion

    payload = TaskCompletion(
        output={"text": "ok"},
        provider_session_id="provider-session-123",
        execution_metadata={
            "provider": "claude-code",
            "duration_ms": 120.5,
            "output_bytes": 100,
            "usage_available": False,
            "session_id": "00000000-0000-4000-8000-000000000001",
        },
    )
    assert payload.provider_session_id == "provider-session-123"
    with pytest.raises(ValidationError):
        TaskCompletion(execution_metadata={"api_key": "must-not-be-logged"})



def test_provider_catalog_distinguishes_native_cli_from_user_managed_grok():
    from zyron_api.agents.adapters import list_provider_adapters

    providers = {item["provider"]: item for item in list_provider_adapters()}
    assert providers["claude-code"]["mode"] == "native_local_cli"
    assert providers["codex"]["executable"] == "codex"
    assert providers["gemini-cli"]["executable"] == "gemini"
    assert providers["grok"]["mode"] == "user_managed_cli_or_mcp_bridge"
    assert providers["generic-mcp"]["mode"] == "streamable_http"



def test_mcp_tool_capability_mapping_is_conservative():
    from zyron_cli.mcp_client import required_capability_for_tool

    assert required_capability_for_tool("read_file") == "code_read"
    assert required_capability_for_tool("apply_patch") == "code_write_proposal"
    assert required_capability_for_tool("run_test") == "test_execution"
    assert required_capability_for_tool("unknown_external_action") == "mcp_tools"


def test_provider_adapters_use_session_resume_only_when_provider_supports_it():
    from zyron_cli.provider_adapters import build_invocation

    assert "--resume" in build_invocation("claude-code", None, [], "session-1")[1]
    assert build_invocation("codex", None, [], "session-2")[1][:3] == [
        "exec", "resume", "session-2",
    ]
    assert "--resume" in build_invocation("gemini-cli", None, [], "session-3")[1]
