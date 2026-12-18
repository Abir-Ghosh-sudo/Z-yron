import pytest
from pydantic import ValidationError

from zyron_api.agents.adapters import get_adapter, list_adapters
from zyron_api.agents.models import AgentHeartbeat, AgentRegistration
from zyron_api.agents.service import hash_connection_token, issue_connection_token


def test_registration_normalizes_and_deduplicates_capabilities() -> None:
    payload = AgentRegistration(
        agent_id="claude-code", display_name="Claude Code", protocol="mcp",
        capabilities=["tool_calling", " reasoning ", "tool_calling"],
    )
    assert payload.capabilities == ["reasoning", "tool_calling"]


def test_heartbeat_normalizes_and_deduplicates_capabilities() -> None:
    payload = AgentHeartbeat(capabilities=["tool_calling", " reasoning ", "tool_calling"])
    assert payload.capabilities == ["reasoning", "tool_calling"]


@pytest.mark.parametrize("capabilities", [
    [""],
    ["invalid capability"],
    ["x" * 65],
    ["bad/value"],
])
def test_heartbeat_rejects_invalid_capabilities(capabilities: list[str]) -> None:
    with pytest.raises(ValidationError):
        AgentHeartbeat(capabilities=capabilities)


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
