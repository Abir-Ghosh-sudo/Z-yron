# Regression test added in PR #38.
import pytest
from pydantic import ValidationError

from zyron_api.agents.models import AgentRegistration


def test_agent_registration_rejects_unapproved_metadata_keys() -> None:
    with pytest.raises(ValidationError):
        AgentRegistration(
            agent_id="local-agent",
            display_name="Local Agent",
            protocol="mcp",
            metadata={"api_key": "never-accept-this"},
        )
