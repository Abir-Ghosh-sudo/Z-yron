"""Deterministic, scope-bound assessment DAG construction for the Agent Hub.

The planner only composes existing specialist agents. It does not grant scope,
invoke tools, generate exploit payloads, or treat agent output as trusted evidence.
Active validation is deliberately excluded from the autonomous default workflow.
"""
from __future__ import annotations

from collections.abc import Mapping, Set

from zyron_api.orchestration.models import AgentTask, WorkflowPlan

# role -> (required capabilities, bounded objective)
_ROLE_SPECS: dict[str, tuple[tuple[str, ...], str]] = {
    "recon": (
        ("http_observation",),
        "Inventory only assets and endpoints explicitly covered by the immutable scope. "
        "Use passive metadata and non-destructive observations; do not expand scope.",
    ),
    "web_security": (
        ("http_observation",),
        "Review authorized web observations for security-control weaknesses. "
        "Do not exploit, bypass controls, or follow out-of-scope links.",
    ),
    "api_security": (
        ("http_observation",),
        "Review authorized API observations for authentication, authorization, "
        "validation and rate-limit weaknesses using non-destructive checks only.",
    ),
    "identity_auth": (
        ("code_read",),
        "Review supplied source and evidence for identity, session and access-control "
        "weaknesses. Do not attempt account takeover or credential use.",
    ),
    "business_logic": (
        ("code_read",),
        "Review supplied source and workflow evidence for business-logic and "
        "state-transition weaknesses. Do not modify data or trigger transactions.",
    ),
    "network_security": (
        ("http_observation",),
        "Summarize only explicitly authorized service observations and configuration "
        "metadata. Do not perform broad port scans or service exploitation.",
    ),
    "cloud_security": (
        ("code_read",),
        "Review explicitly supplied cloud configuration and IAM evidence. Do not "
        "invoke cloud APIs or change resources.",
    ),
    "code_audit": (
        ("code_read",),
        "Inspect only owner-authorized source artifacts for security weaknesses. "
        "Return file and line evidence; do not execute untrusted project code.",
    ),
    "supply_chain": (
        ("code_read",),
        "Review dependency manifests, lockfiles and provenance evidence. Do not "
        "install or execute packages.",
    ),
    "credential_exposure": (
        ("code_read",),
        "Identify possible secret exposure in supplied artifacts. Never reproduce "
        "secret values; return redacted locations and fingerprints only.",
    ),
    "ai_security": (
        ("http_observation",),
        "Review authorized AI application observations for prompt-boundary, data "
        "handling and tool-permission weaknesses without attempting data extraction.",
    ),
    "vulnerability_intel": (
        ("reasoning", "structured_output"),
        "Enrich candidate findings with authoritative CVE, CWE and vendor-advisory "
        "context. Distinguish confirmed facts from hypotheses.",
    ),
    "evidence_validator": (
        ("reasoning", "structured_output"),
        "Independently assess the supplied evidence for reproducibility, scope binding, "
        "provenance and contradictions. Do not promote unverified claims.",
    ),
    "remediation": (
        ("code_write_proposal",),
        "Propose minimal reviewable remediation changes for validated findings. "
        "Do not apply changes or modify production systems.",
    ),
    "reporting": (
        ("reasoning", "structured_output"),
        "Produce a traceable report separating validated findings, unverified leads, "
        "limitations and remediation proposals.",
    ),
}

_REQUIRED_ROLES = frozenset({"recon", "evidence_validator", "reporting"})


def build_assessment_plan(
    *,
    workflow_id: str,
    owner_id: str,
    scope_snapshot_id: str,
    agent_connections: Mapping[str, str],
    approved_roles: Set[str] = frozenset(),
    max_concurrency: int = 4,
) -> WorkflowPlan:
    """Build a bounded default assessment DAG from explicitly selected connections.

    Every role must map to an already registered owner-bound connection. Tasks are
    approval-gated unless the caller explicitly includes the role in approved_roles.
    The evidence validator and report are mandatory; exploitation_validation is
    intentionally not part of this autonomous, non-destructive template.
    """
    if not isinstance(agent_connections, Mapping):
        raise ValueError("agent_connections must map roles to connection IDs")
    roles = set(agent_connections)
    unknown = roles - set(_ROLE_SPECS)
    if unknown:
        raise ValueError(f"unsupported assessment roles: {', '.join(sorted(unknown))}")
    missing = _REQUIRED_ROLES - roles
    if missing:
        raise ValueError(f"required assessment roles missing: {', '.join(sorted(missing))}")
    if set(approved_roles) - roles:
        raise ValueError("approved_roles must be selected agent roles")

    for role, connection_id in agent_connections.items():
        if not isinstance(connection_id, str) or not connection_id.strip() or len(connection_id) > 80:
            raise ValueError(f"invalid connection ID for role {role}")
    if len(set(agent_connections.values())) != len(agent_connections):
        raise ValueError("each specialist role must use a distinct agent connection")

    tasks: list[AgentTask] = []
    specialist_ids: list[str] = []
    analysis_roles = sorted(roles - {"recon", "vulnerability_intel", "evidence_validator", "remediation", "reporting"})
    for role in ["recon", *analysis_roles]:
        if role not in roles:
            continue
        dependencies = ("recon",) if role != "recon" else ()
        capabilities, objective = _ROLE_SPECS[role]
        tasks.append(AgentTask(
            task_id=role,
            agent_id=agent_connections[role],
            objective=objective,
            depends_on=dependencies,
            required_capabilities=capabilities,
            timeout_seconds=300,
            max_attempts=2,
            approval_required=role not in approved_roles,
        ))
        if role != "recon":
            specialist_ids.append(role)

    if "vulnerability_intel" in roles:
        capabilities, objective = _ROLE_SPECS["vulnerability_intel"]
        tasks.append(AgentTask(
            task_id="vulnerability_intel",
            agent_id=agent_connections["vulnerability_intel"],
            objective=objective,
            depends_on=tuple(specialist_ids or ["recon"]),
            required_capabilities=capabilities,
            timeout_seconds=180,
            max_attempts=2,
            approval_required="vulnerability_intel" not in approved_roles,
        ))

    validation_dependencies = list(specialist_ids)
    if "vulnerability_intel" in roles:
        validation_dependencies.append("vulnerability_intel")
    if not validation_dependencies:
        validation_dependencies.append("recon")
    capabilities, objective = _ROLE_SPECS["evidence_validator"]
    tasks.append(AgentTask(
        task_id="evidence_validator",
        agent_id=agent_connections["evidence_validator"],
        objective=objective,
        depends_on=tuple(validation_dependencies),
        required_capabilities=capabilities,
        timeout_seconds=240,
        max_attempts=2,
        approval_required="evidence_validator" not in approved_roles,
    ))

    report_dependencies = ["evidence_validator"]
    if "remediation" in roles:
        capabilities, objective = _ROLE_SPECS["remediation"]
        tasks.append(AgentTask(
            task_id="remediation",
            agent_id=agent_connections["remediation"],
            objective=objective,
            depends_on=("evidence_validator",),
            required_capabilities=capabilities,
            timeout_seconds=180,
            max_attempts=2,
            approval_required="remediation" not in approved_roles,
        ))
        report_dependencies.append("remediation")

    capabilities, objective = _ROLE_SPECS["reporting"]
    tasks.append(AgentTask(
        task_id="reporting",
        agent_id=agent_connections["reporting"],
        objective=objective,
        depends_on=tuple(report_dependencies),
        required_capabilities=capabilities,
        timeout_seconds=180,
        max_attempts=2,
        approval_required="reporting" not in approved_roles,
    ))

    return WorkflowPlan(
        workflow_id=workflow_id,
        owner_id=owner_id,
        scope_snapshot_id=scope_snapshot_id,
        tasks=tuple(tasks),
        max_concurrency=max_concurrency,
    )
