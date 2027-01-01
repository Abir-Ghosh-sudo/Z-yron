import pytest

from zyron_api.orchestration.assessment_plan import build_assessment_plan
from zyron_api.orchestration.models import TaskStatus


def connections(*roles):
    return {role: f"connection-{role}" for role in roles}


def test_default_assessment_plan_is_dependency_ordered_and_approval_gated():
    plan = build_assessment_plan(
        workflow_id="workflow-1",
        owner_id="owner-1",
        scope_snapshot_id="scope-immutable-1",
        agent_connections=connections(
            "recon", "web_security", "api_security", "code_audit",
            "vulnerability_intel", "evidence_validator", "remediation", "reporting",
        ),
    )
    tasks = {task.task_id: task for task in plan.tasks}
    assert tasks["web_security"].depends_on == ("recon",)
    assert tasks["api_security"].depends_on == ("recon",)
    assert "vulnerability_intel" in tasks["evidence_validator"].depends_on
    assert tasks["remediation"].depends_on == ("evidence_validator",)
    assert tasks["reporting"].depends_on == ("evidence_validator", "remediation")
    assert all(task.approval_required for task in plan.tasks)
    assert all(task.required_capabilities for task in plan.tasks)
    assert plan.scope_snapshot_id == "scope-immutable-1"


def test_explicitly_approved_roles_are_not_approval_gated():
    plan = build_assessment_plan(
        workflow_id="workflow-2",
        owner_id="owner-1",
        scope_snapshot_id="scope-immutable-1",
        agent_connections=connections("recon", "evidence_validator", "reporting"),
        approved_roles={"recon", "evidence_validator"},
    )
    tasks = {task.task_id: task for task in plan.tasks}
    assert tasks["recon"].approval_required is False
    assert tasks["evidence_validator"].approval_required is False
    assert tasks["reporting"].approval_required is True


def test_assessment_plan_requires_core_specialists():
    with pytest.raises(ValueError, match="required assessment roles missing"):
        build_assessment_plan(
            workflow_id="workflow-3",
            owner_id="owner-1",
            scope_snapshot_id="scope-immutable-1",
            agent_connections=connections("recon", "reporting"),
        )


def test_assessment_plan_rejects_unknown_roles_and_duplicate_connections():
    with pytest.raises(ValueError, match="unsupported assessment roles"):
        build_assessment_plan(
            workflow_id="workflow-4",
            owner_id="owner-1",
            scope_snapshot_id="scope-immutable-1",
            agent_connections=connections("recon", "evidence_validator", "reporting", "exploit_anything"),
        )
    with pytest.raises(ValueError, match="distinct agent connection"):
        build_assessment_plan(
            workflow_id="workflow-5",
            owner_id="owner-1",
            scope_snapshot_id="scope-immutable-1",
            agent_connections={
                "recon": "same", "evidence_validator": "same", "reporting": "reporter",
            },
        )


def test_default_plan_excludes_active_exploitation_validation():
    plan = build_assessment_plan(
        workflow_id="workflow-6",
        owner_id="owner-1",
        scope_snapshot_id="scope-immutable-1",
        agent_connections=connections("recon", "evidence_validator", "reporting"),
    )
    assert "exploitation_validation" not in {task.task_id for task in plan.tasks}
