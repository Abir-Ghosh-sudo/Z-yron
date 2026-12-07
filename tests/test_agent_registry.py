from zyron_api.agents.registry import AGENT_PROFILES, get_agent_profile, list_agent_profiles


def test_registry_contains_18_unique_agents() -> None:
    ids = [profile.agent_id for profile in AGENT_PROFILES]

    assert len(ids) == 18
    assert len(ids) == len(set(ids))


def test_sql_injection_has_a_dedicated_agent() -> None:
    profile = get_agent_profile("sql_injection")

    assert profile is not None
    assert profile.name == "SQL Injection"
    assert "tool_calling" in profile.model_capabilities
    assert profile.approval_required_for_active_testing is True


def test_public_registry_contains_no_provider_credentials() -> None:
    profiles = list_agent_profiles()

    assert all("api_key" not in str(profile).lower() for profile in profiles)
    assert all("secret" not in str(profile).lower() for profile in profiles)
