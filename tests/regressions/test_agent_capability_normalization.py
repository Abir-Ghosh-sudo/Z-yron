# Regression test added in PR #37.
from zyron_api.agents.models import AgentRegistration


def test_agent_capabilities_are_normalized_and_deduplicated() -> None:
    registration = AgentRegistration(
        agent_id="local-agent",
        display_name="Local Agent",
        protocol="mcp",
        capabilities=["  SQL_AUDIT ", "sql_audit", "Code-Review"],
    )

    assert registration.capabilities == ["code-review", "sql_audit"]
