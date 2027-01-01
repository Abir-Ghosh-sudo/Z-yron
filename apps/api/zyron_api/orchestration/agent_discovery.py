"""Capability-aware discovery and deterministic selection of live Agent Hub peers."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass


ROLE_CAPABILITIES: dict[str, tuple[str, ...]] = {
    "recon": ("http_observation",),
    "web_security": ("http_observation",),
    "api_security": ("http_observation",),
    "identity_auth": ("code_read",),
    "business_logic": ("code_read",),
    "network_security": ("http_observation",),
    "cloud_security": ("code_read",),
    "code_audit": ("code_read",),
    "supply_chain": ("code_read",),
    "credential_exposure": ("code_read",),
    "ai_security": ("http_observation",),
    "vulnerability_intel": ("reasoning", "structured_output"),
    "evidence_validator": ("reasoning", "structured_output"),
    "remediation": ("code_write_proposal",),
    "reporting": ("reasoning", "structured_output"),
}


@dataclass(frozen=True, slots=True)
class AgentCandidate:
    connection_id: str
    agent_id: str
    display_name: str
    protocol: str
    capabilities: frozenset[str]
    status: str


def discover_role_candidates(
    connections: Iterable[Mapping[str, object]],
) -> dict[str, list[dict[str, object]]]:
    """Return owner-scoped, live, non-revoked candidates for every specialist role."""
    candidates: list[AgentCandidate] = []
    for row in connections:
        status = str(row.get("status", "offline"))
        if status != "active" or row.get("revoked_at") is not None:
            continue
        connection_id = row.get("agent_connection_id")
        agent_id = row.get("agent_id")
        capabilities = row.get("capabilities")
        if not isinstance(connection_id, str) or not isinstance(agent_id, str):
            continue
        if not isinstance(capabilities, (list, tuple)) or len(capabilities) > 64:
            continue
        normalized = frozenset(
            value.strip().lower() for value in capabilities
            if isinstance(value, str) and 0 < len(value) <= 64
        )
        candidates.append(AgentCandidate(
            connection_id=connection_id,
            agent_id=agent_id,
            display_name=str(row.get("display_name", agent_id))[:120],
            protocol=str(row.get("protocol", "bridge")),
            capabilities=normalized,
            status=status,
        ))

    result: dict[str, list[dict[str, object]]] = {}
    for role, required in ROLE_CAPABILITIES.items():
        eligible = [
            item for item in candidates if set(required).issubset(item.capabilities)
        ]
        eligible.sort(key=lambda item: (
            len(item.capabilities - set(required)),
            item.agent_id,
            item.connection_id,
        ))
        result[role] = [{
            "connection_id": item.connection_id,
            "agent_id": item.agent_id,
            "display_name": item.display_name,
            "protocol": item.protocol,
            "capabilities": sorted(item.capabilities),
            "required_capabilities": list(required),
        } for item in eligible]
    return result


def select_assessment_agents(
    discovered: Mapping[str, list[dict[str, object]]],
    *,
    requested_roles: Iterable[str] | None = None,
) -> dict[str, dict[str, object]]:
    """Select distinct live peers deterministically; never invent or elevate capabilities."""
    roles = sorted(set(requested_roles or ("recon", "web_security", "api_security",
                                          "code_audit", "vulnerability_intel",
                                          "evidence_validator", "reporting")))
    unknown = set(roles) - set(ROLE_CAPABILITIES)
    if unknown:
        raise ValueError("unsupported assessment roles: " + ", ".join(sorted(unknown)))
    required = {"recon", "evidence_validator", "reporting"}
    if not required.issubset(roles):
        raise ValueError("recon, evidence_validator and reporting are required")
    missing_core = sorted(role for role in required if not discovered.get(role))
    if missing_core:
        raise ValueError("no live agent satisfies required roles: " + ", ".join(missing_core))
    selected: dict[str, dict[str, object]] = {}
    used: set[str] = set()
    for role in roles:
        options = discovered.get(role, [])
        choice = next(
            (candidate for candidate in options
             if isinstance(candidate.get("connection_id"), str)
             and candidate["connection_id"] not in used),
            None,
        )
        if choice is None:
            raise ValueError(f"no distinct live agent satisfies role: {role}")
        selected[role] = dict(choice)
        used.add(str(choice["connection_id"]))
    return selected
