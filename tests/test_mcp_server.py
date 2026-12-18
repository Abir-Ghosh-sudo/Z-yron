from __future__ import annotations

import pytest
from mcp import Client

from zyron_api.agents.mcp_server import create_mcp_server


def test_mcp_server_requires_a_connection_token() -> None:
    with pytest.raises(ValueError):
        create_mcp_server("")


@pytest.mark.asyncio
async def test_mcp_server_exposes_expected_read_and_lifecycle_tools() -> None:
    server = create_mcp_server("zyr_agent_test_token_with_sufficient_entropy")
    async with Client(server) as client:
        result = await client.list_tools()

    names = {tool.name for tool in result.tools}
    assert names == {
        "list_security_specialists",
        "get_my_connection_status",
        "list_my_assessments",
        "get_my_assessment",
        "cancel_my_queued_assessment",
    }
