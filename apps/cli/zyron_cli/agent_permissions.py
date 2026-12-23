"""Least-privilege mapping from agent capabilities to server-side permissions."""
from __future__ import annotations

from collections.abc import Iterable

CAPABILITY_PERMISSIONS: dict[str, frozenset[str]] = {
    "reasoning": frozenset(),
    "structured_output": frozenset(),
    "code": frozenset({"project.source.read"}),
    "code_read": frozenset({"project.source.read"}),
    "code_write_proposal": frozenset({"patch.propose"}),
    "test_execution": frozenset({"sandbox.test.execute"}),
    "http_observation": frozenset({"scope.http.observe"}),
    "mcp_tools": frozenset({"mcp.tools.discover"}),
    "tool_calling": frozenset({"tools.request"}),
}


def permissions_for_capabilities(capabilities: Iterable[str]) -> frozenset[str]:
    """Unknown capabilities grant nothing; active testing always needs a separate approval."""
    permissions: set[str] = set()
    for capability in capabilities:
        permissions.update(CAPABILITY_PERMISSIONS.get(capability, frozenset()))
    return frozenset(permissions)


def enforce_tool_permission(tool_name: str, capabilities: Iterable[str]) -> None:
    """Reject a tool call unless its required capability is explicitly advertised."""
    requirements = {
        "read_file": "code_read",
        "search_code": "code_read",
        "propose_patch": "code_write_proposal",
        "run_test": "test_execution",
        "http_observe": "http_observation",
    }
    required = requirements.get(tool_name)
    if required is None or required not in set(capabilities):
        raise PermissionError("Agent capability does not authorize this tool")
