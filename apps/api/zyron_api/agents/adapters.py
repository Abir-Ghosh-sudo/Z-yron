"""Transport-neutral contracts for BYOAI agent adapters.

Adapters describe how a user-owned agent connects. They do not execute arbitrary
commands, grant target authorization, or expose provider credentials to Z-yron.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from zyron_api.agents.models import Protocol as AgentProtocol


@dataclass(frozen=True)
class AdapterDescriptor:
    protocol: AgentProtocol
    display_name: str
    supports_capability_discovery: bool
    connection_direction: str = "agent_to_zyron"


@runtime_checkable
class AgentAdapter(Protocol):
    """Minimal contract implemented by a concrete MCP/CLI/bridge connector."""

    @property
    def descriptor(self) -> AdapterDescriptor: ...

    def validate_handshake(self, payload: dict[str, object]) -> dict[str, object]: ...


ADAPTERS: tuple[AdapterDescriptor, ...] = (
    AdapterDescriptor("mcp", "Model Context Protocol Streamable HTTP", True),
    AdapterDescriptor("cli", "User-managed local CLI agent", True),
    AdapterDescriptor("bridge", "Custom agent bridge", True),
)

PROVIDER_ADAPTERS: tuple[dict[str, object], ...] = (
    {
        "provider": "claude-code",
        "display_name": "Claude Code",
        "mode": "native_local_cli",
        "executable": "claude",
        "capability_discovery": "local_profile_plus_authenticated_heartbeat",
    },
    {
        "provider": "codex",
        "display_name": "OpenAI Codex CLI",
        "mode": "native_local_cli",
        "executable": "codex",
        "capability_discovery": "local_profile_plus_authenticated_heartbeat",
    },
    {
        "provider": "gemini-cli",
        "display_name": "Gemini CLI",
        "mode": "native_local_cli",
        "executable": "gemini",
        "capability_discovery": "local_profile_plus_authenticated_heartbeat",
    },
    {
        "provider": "grok",
        "display_name": "Grok",
        "mode": "user_managed_cli_or_mcp_bridge",
        "executable": None,
        "capability_discovery": "explicit_user_bridge_profile",
    },
    {
        "provider": "generic-mcp",
        "display_name": "External MCP server",
        "mode": "streamable_http",
        "executable": None,
        "capability_discovery": "initialize_and_tools_list",
    },
)


def list_adapters() -> list[dict[str, object]]:
    return [
        {
            "protocol": item.protocol,
            "display_name": item.display_name,
            "supports_capability_discovery": item.supports_capability_discovery,
            "connection_direction": item.connection_direction,
        }
        for item in ADAPTERS
    ]


def get_adapter(protocol: str) -> AdapterDescriptor | None:
    return next((item for item in ADAPTERS if item.protocol == protocol), None)



def list_provider_adapters() -> list[dict[str, object]]:
    """Return provider connection workflows without claiming unverified runtimes."""
    return [dict(item) for item in PROVIDER_ADAPTERS]
