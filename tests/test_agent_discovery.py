from zyron_api.orchestration.agent_discovery import (
    discover_role_candidates, select_assessment_agents,
)


def row(connection_id, agent_id, capabilities, status="active"):
    return {
        "agent_connection_id": connection_id,
        "agent_id": agent_id,
        "display_name": agent_id,
        "protocol": "mcp",
        "capabilities": capabilities,
        "status": status,
        "revoked_at": None,
    }


def test_discovery_filters_offline_and_selects_only_declared_capabilities():
    found = discover_role_candidates([
        row("1", "offline", ["http_observation"], "offline"),
        row("2", "reader", ["code_read"]),
        row("3", "web", ["http_observation"]),
        row("4", "reporter", ["reasoning", "structured_output"]),
    ])
    assert [x["connection_id"] for x in found["web_security"]] == ["3"]
    assert [x["connection_id"] for x in found["code_audit"]] == ["2"]
    assert found["recon"][0]["connection_id"] == "3"
    assert found["reporting"][0]["connection_id"] == "4"


def test_selector_requires_core_roles_and_distinct_connections():
    found = discover_role_candidates([
        row("1", "web", ["http_observation"]),
        row("2", "reporter", ["reasoning", "structured_output"]),
    ])
    try:
        select_assessment_agents(found)
    except ValueError as exc:
        assert "recon" in str(exc)
    else:
        raise AssertionError("missing recon must fail closed")


def test_selector_never_reuses_one_connection_for_multiple_roles():
    found = discover_role_candidates([
        row("1", "multi", ["http_observation", "reasoning", "structured_output"]),
    ])
    try:
        select_assessment_agents(found, requested_roles=["recon", "evidence_validator", "reporting"])
    except ValueError as exc:
        assert "distinct live agent" in str(exc)
    else:
        raise AssertionError("a single peer must not impersonate independent specialists")
