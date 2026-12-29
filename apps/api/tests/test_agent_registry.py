"""Contract tests for the specialist agent registry."""
from zyron_api.agents.registry import AGENT_PROFILES, get_agent_profile, list_agent_profiles


def test_required_specialist_roles_are_registered() -> None:
    required = {
        "recon",
        "web_security",
        "api_security",
        "identity_auth",
        "exploitation_validation",
        "vulnerability_research",
        "evidence",
        "remediation",
    }
    registered = {profile.agent_id for profile in AGENT_PROFILES}
    assert required <= registered


def test_active_security_roles_require_approval_by_default() -> None:
    for role in ("recon", "web_security", "api_security", "exploitation_validation"):
        profile = get_agent_profile(role)
        assert profile is not None
        assert profile.approval_required_for_active_testing is True


def test_registry_public_metadata_is_stable_and_nonempty() -> None:
    items = list_agent_profiles()
    assert len(items) == len(AGENT_PROFILES)
    assert all(item["agent_id"] and item["name"] and item["responsibility"] for item in items)
