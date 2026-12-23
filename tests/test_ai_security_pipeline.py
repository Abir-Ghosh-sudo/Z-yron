from __future__ import annotations

import pytest

from zyron_api.ai_security.engine import (
    AgentOpinion,
    Hypothesis,
    build_code_intelligence,
    build_consensus,
    create_assessment_plan,
    propose_remediation,
    reason_vulnerabilities,
    run_assessment_pipeline,
    run_regression,
    verify_hypothesis_independently,
)
from zyron_api.security_testing.models import SourceFile


def _source() -> list[SourceFile]:
    return [
        SourceFile(
            path="app.py",
            content=(
                "from flask import request\n"
                "@app.post('/login')\n"
                "def login():\n"
                "    query = 'SELECT * FROM users ' + request.args['name']\n"
                "    cursor.execute(query)\n"
                "    return query\n"
            ),
        ),
        SourceFile(
            path="requirements.txt",
            content="flask==3.0.0\npsycopg[binary]>=3.2\n",
        ),
    ]


def test_code_intelligence_maps_routes_dependencies_and_trust_boundaries():
    intelligence = build_code_intelligence(_source())
    assert any(route.path == "/login" and route.method == "POST" for route in intelligence.routes)
    assert "requirements.txt" in intelligence.dependencies
    assert any(item["kind"] == "untrusted-input" for item in intelligence.trust_boundaries)
    assert any(item.category == "injection" for item in intelligence.signals)


def test_planner_is_bound_to_immutable_scope_and_has_seven_stage_tasks():
    intelligence = build_code_intelligence(_source())
    plan = create_assessment_plan(
        project_id="project-1",
        scope_snapshot_id="scope_0123456789abcdef01234567",
        authorized_targets=["https://owned.example"],
        intelligence=intelligence,
    )
    assert plan.authorized_targets == ("https://owned.example",)
    assert len(plan.tasks) == 7
    assert "No scope expansion" in plan.excluded_actions
    assert plan.scope_snapshot_id == "scope_0123456789abcdef01234567"


def test_reasoning_verifier_and_remediation_keep_findings_as_potential():
    intelligence = build_code_intelligence(_source())
    hypotheses = reason_vulnerabilities(intelligence)
    hypothesis = next(item for item in hypotheses if item.category == "injection")
    verification = verify_hypothesis_independently(hypothesis, intelligence)
    remediation = propose_remediation(hypothesis, verification)
    assert hypothesis.status == "potential"
    assert verification.verdict == "supported_potential"
    assert "parameterized" in remediation.patch_guidance
    assert remediation.auto_applied is False


def test_consensus_requires_multiple_supporting_agents():
    hypothesis = Hypothesis(
        "a" * 32, "xss", "Potential XSS", "high", .8,
        ("signal-1",), "test",
    )
    one = build_consensus(hypothesis, [
        AgentOpinion("agent-a", hypothesis.fingerprint, "supported", .9, ("signal-1",)),
    ])
    two = build_consensus(hypothesis, [
        AgentOpinion("agent-a", hypothesis.fingerprint, "supported", .9, ("signal-1",)),
        AgentOpinion("agent-b", hypothesis.fingerprint, "supported", .8, ("signal-1",)),
    ])
    assert one.verdict == "inconclusive"
    assert two.verdict == "supported_potential"


@pytest.mark.asyncio
async def test_regression_compares_before_and_after_source_without_claiming_tests_pass():
    before = _source()
    after = [
        SourceFile(path="app.py", content="def login():\n    return 'ok'\n"),
        SourceFile(path="requirements.txt", content="flask==3.0.0\n"),
    ]
    intelligence = build_code_intelligence(before)
    hypothesis = next(item for item in reason_vulnerabilities(intelligence) if item.category == "injection")
    result = await run_regression(before=before, after=after, hypothesis=hypothesis)
    assert result.before_present is True
    assert result.after_present is False
    assert result.tests_passed is None
    assert result.status == "static_indicator_removed_tests_not_run"


@pytest.mark.asyncio
async def test_full_pipeline_returns_all_seven_engine_outputs():
    result = await run_assessment_pipeline(
        project_id="project-1",
        scope_snapshot_id="scope_0123456789abcdef01234567",
        authorized_targets=["https://owned.example"],
        files=_source(),
    )
    assert result["execution"] == "deterministic_source_only_with_optional_byoai_advisory"
    assert result["plan"]["scope_snapshot_id"] == "scope_0123456789abcdef01234567"
    assert result["hypotheses"]
    assert result["verifications"]
    assert result["remediations"]
    assert result["consensus"]
    assert result["regression"]["available"] is True


def test_source_bundle_rejects_duplicate_paths():
    with pytest.raises(ValueError, match="Duplicate source paths"):
        build_code_intelligence([
            SourceFile(path="same.py", content="a = 1"),
            SourceFile(path="same.py", content="b = 2"),
        ])


def test_live_agent_consensus_requires_valid_evidence_linked_independent_opinions():
    from zyron_api.ai_security.engine import collect_live_agent_consensus

    hypothesis = Hypothesis(
        "b" * 32, "injection", "Potential injection", "high", .8,
        ("signal-1", "signal-2"), "correlated source evidence",
    )
    accepted = collect_live_agent_consensus([hypothesis], {
        "vulnerability_analyst": {
            "opinions": [{
                "fingerprint": hypothesis.fingerprint,
                "verdict": "supported",
                "confidence": .8,
                "evidence_ids": ["signal-1"],
            }],
        },
        "evidence_validator": {
            "opinions": [{
                "fingerprint": hypothesis.fingerprint,
                "verdict": "supported",
                "confidence": .9,
                "evidence_ids": ["signal-1", "signal-2"],
            }],
        },
    })
    assert accepted[0].verdict == "supported_potential"
    assert set(accepted[0].supporting_agents) == {"vulnerability_analyst", "evidence_validator"}

    rejected = collect_live_agent_consensus([hypothesis], {
        "vulnerability_analyst": {
            "opinions": [{
                "fingerprint": hypothesis.fingerprint,
                "verdict": "supported",
                "confidence": .99,
                "evidence_ids": ["made-up-evidence"],
            }],
        },
        "evidence_validator": {
            "opinions": [{
                "fingerprint": hypothesis.fingerprint,
                "verdict": "supported",
                "confidence": .99,
                "evidence_ids": ["signal-1"],
            }],
        },
    })
    assert rejected[0].verdict == "inconclusive"
    assert rejected[0].supporting_agents == ("evidence_validator",)

    empty_evidence = collect_live_agent_consensus([hypothesis], {
        "vulnerability_analyst": {
            "opinions": [{
                "fingerprint": hypothesis.fingerprint,
                "verdict": "supported",
                "confidence": .99,
                "evidence_ids": [],
            }],
        },
        "evidence_validator": {
            "opinions": [{
                "fingerprint": hypothesis.fingerprint,
                "verdict": "supported",
                "confidence": .99,
                "evidence_ids": ["signal-1"],
            }],
        },
    })
    assert empty_evidence[0].verdict == "inconclusive"
    assert empty_evidence[0].supporting_agents == ("evidence_validator",)


def test_live_agent_request_requires_seven_distinct_specialist_connections():
    from pydantic import ValidationError

    from zyron_api.ai_security.router import AIAgentWorkflowRequest

    keys = (
        "planner", "code_intelligence", "vulnerability_analyst",
        "evidence_validator", "remediation", "regression", "consensus",
    )
    connections = {key: f"00000000-0000-4000-8000-{index:012d}" for index, key in enumerate(keys, 1)}
    valid = AIAgentWorkflowRequest(
        scope_snapshot_id="scope_0123456789abcdef01234567",
        files=_source(),
        agent_connections=connections,
        approval_confirmed=True,
    )
    assert len(valid.agent_connections) == 7

    duplicate = dict(connections)
    duplicate["consensus"] = duplicate["planner"]
    with pytest.raises(ValidationError):
        AIAgentWorkflowRequest(
            scope_snapshot_id="scope_0123456789abcdef01234567",
            files=_source(),
            agent_connections=duplicate,
            approval_confirmed=True,
        )



def test_patch_artifacts_accept_only_bounded_single_file_diffs_for_supplied_paths():
    from zyron_api.ai_security.engine import validate_patch_artifacts

    accepted = validate_patch_artifacts({
        "patches": [{
            "path": "app.py",
            "unified_diff": (
                "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n"
                "-query = build_sql(user_input)\n+query = cursor.execute(SQL, (user_input,))\n"
            ),
            "rationale": "Use a parameterized query.",
        }],
    }, ["app.py"])
    assert accepted[0]["status"] == "accepted_for_human_review"
    assert accepted[0]["auto_applied"] is False

    rejected = validate_patch_artifacts({
        "patches": [
            {"path": "../secrets.env", "unified_diff": "bad"},
            {
                "path": "app.py",
                "unified_diff": (
                    "--- a/other.py\n+++ b/other.py\n@@ -1 +1 @@\n"
                    "-old\n+new\n"
                ),
            },
            {"path": "app.py", "unified_diff": "--- a/app.py\n+++ b/app.py\n@@ -1 +1 @@\n" + "x" * 70_000},
        ],
    }, ["app.py"])
    assert [item["status"] for item in rejected] == ["rejected", "rejected", "rejected"]



def test_live_agent_context_is_valid_json_within_budget():
    import json

    from zyron_api.ai_security.router import _bounded_context_text

    encoded = _bounded_context_text({
        "scope_snapshot_id": "scope_0123456789abcdef01234567",
        "architecture": "service " * 100,
        "files": [{"path": f"src/{index}.py"} for index in range(200)],
        "signals": [{"excerpt": "x" * 300} for _ in range(200)],
        "limitations": "Source-only assessment.",
    }, max_chars=500)
    assert len(encoded) <= 500
    parsed = json.loads(encoded)
    assert parsed["scope_snapshot_id"] == "scope_0123456789abcdef01234567"


def test_patch_artifacts_reject_windows_style_path_traversal():
    from zyron_api.ai_security.engine import validate_patch_artifacts

    result = validate_patch_artifacts({
        "patches": [{"path": r"src\\..\\secrets.env", "unified_diff": "bad"}],
    }, ["src/app.py"])
    assert result[0]["status"] == "rejected"
