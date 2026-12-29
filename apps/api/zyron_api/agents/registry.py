"""Deterministic registry for Z-yron's specialist agents.

This registry describes responsibilities and model capability requirements only.
It does not authorize targets, execute tools, or allow agents to expand scope.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class AgentProfile:
    agent_id: str
    name: str
    responsibility: str
    model_capabilities: tuple[str, ...]
    approval_required_for_active_testing: bool = True


AGENT_PROFILES: tuple[AgentProfile, ...] = (
    AgentProfile("planner", "Planner", "Build a scope-bound assessment plan.", ("reasoning", "structured_output"), False),
    AgentProfile("recon", "Recon", "Inventory only explicitly authorized assets.", ("reasoning", "tool_calling")),
    AgentProfile("web_security", "Web Security", "Assess authorized web application security controls.", ("reasoning", "tool_calling")),
    AgentProfile("sql_injection", "SQL Injection", "Assess injection risks using approved non-destructive checks.", ("reasoning", "code", "tool_calling")),
    AgentProfile("api_security", "API Security", "Assess API authorization, validation and rate-limit controls.", ("reasoning", "code", "tool_calling")),
    AgentProfile("identity_auth", "Identity & Authentication", "Review authentication, sessions and access-control flows.", ("reasoning", "code")),
    AgentProfile("business_logic", "Business Logic", "Review workflow and state-transition abuse cases.", ("reasoning", "structured_output")),
    AgentProfile("network_security", "Network Security", "Assess approved network exposure and service configuration.", ("reasoning", "tool_calling")),
    AgentProfile("cloud_security", "Cloud Security", "Review explicitly connected cloud resources and IAM posture.", ("reasoning", "tool_calling")),
    AgentProfile("code_audit", "Code Audit", "Inspect source code for security weaknesses.", ("reasoning", "code")),
    AgentProfile("supply_chain", "Supply Chain", "Review dependencies, known vulnerabilities and package provenance.", ("reasoning", "code")),
    AgentProfile("credential_exposure", "Credential Exposure", "Identify exposed credentials without disclosing their values.", ("reasoning", "code")),
    AgentProfile("ai_security", "AI Security", "Assess AI application boundaries, prompt handling and tool permissions.", ("reasoning", "tool_calling")),
    AgentProfile("vulnerability_intel", "Vulnerability Intelligence", "Enrich findings with authoritative vulnerability intelligence.", ("reasoning", "structured_output")),
    AgentProfile("vulnerability_research", "Vulnerability Research", "Research CVE, CWE, vendor advisories and affected-version evidence.", ("reasoning", "structured_output")),
    AgentProfile("exploitation_validation", "Exploitation Validation", "Validate suspected issues only with approved, non-destructive proof checks.", ("reasoning", "code", "tool_calling")),
    AgentProfile("evidence", "Evidence", "Collect bounded, redacted and reproducible evidence for agent findings.", ("reasoning", "code", "structured_output")),
    AgentProfile("evidence_validator", "Evidence Validator", "Independently validate evidence and reduce false positives.", ("reasoning", "code", "vision")),
    AgentProfile("remediation", "Remediation", "Propose minimal, reviewable fixes for validated findings.", ("reasoning", "code")),
    AgentProfile("regression", "Regression", "Verify fixes with approved, repeatable checks.", ("reasoning", "code", "tool_calling")),
    AgentProfile("reporting", "Reporting", "Produce traceable security assessment reports.", ("reasoning", "structured_output")),
)


def list_agent_profiles() -> list[dict[str, object]]:
    """Return public, non-sensitive agent metadata for the API and UI."""
    return [asdict(profile) for profile in AGENT_PROFILES]


def get_agent_profile(agent_id: str) -> AgentProfile | None:
    """Resolve an agent by its stable identifier."""
    return next((profile for profile in AGENT_PROFILES if profile.agent_id == agent_id), None)
