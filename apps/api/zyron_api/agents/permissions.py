"""Server-side permission mapping for connected-agent capabilities.

Capabilities are claims about an agent's functionality, not grants. The owner
principal must independently possess every mapped permission before dispatch.
Unknown capabilities fail closed.
"""
from __future__ import annotations

from zyron_api.auth.rbac import Permission


CAPABILITY_PERMISSIONS: dict[str, frozenset[Permission]] = {
    "reasoning": frozenset(),
    "structured_output": frozenset(),
    "code": frozenset({Permission.PROJECT_READ}),
    "code_read": frozenset({Permission.PROJECT_READ}),
    "code_write_proposal": frozenset({Permission.PROJECT_WRITE}),
    "test_execution": frozenset({Permission.SCAN_CREATE}),
    "http_observation": frozenset({Permission.SCAN_CREATE}),
    "mcp_tools": frozenset({Permission.AGENT_READ}),
    "tool_calling": frozenset({Permission.AGENT_MANAGE}),
    "vision": frozenset({Permission.PROJECT_READ}),
}


class UnknownAgentCapability(ValueError):
    """Raised when a task requests a capability without an explicit policy."""


def permissions_for_capabilities(capabilities: list[str]) -> frozenset[Permission]:
    permissions: set[Permission] = set()
    for capability in capabilities:
        mapped = CAPABILITY_PERMISSIONS.get(capability)
        if mapped is None:
            raise UnknownAgentCapability(f"Unsupported agent capability: {capability}")
        permissions.update(mapped)
    return frozenset(permissions)
