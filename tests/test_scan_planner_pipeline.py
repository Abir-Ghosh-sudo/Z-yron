from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from zyron_api.policy.scope import (
    AuthorizationDeclaration, AuthorizedTarget, ScopeSnapshot,
)
from zyron_api.scans.evidence import calculate_confidence, evidence_fingerprint, normalize_evidence
from zyron_api.scans.planner import build_scan_plan


def scope(modes: tuple[str, ...]) -> ScopeSnapshot:
    return ScopeSnapshot(
        snapshot_id="immutable-scope-1",
        owner_id="owner-1",
        created_at=datetime.now(UTC),
        authorization=AuthorizationDeclaration(
            authorization_ref="authorization-1",
            authorized_by="owner-1",
            confirmed=True,
            valid_until=datetime.now(UTC) + timedelta(hours=1),
        ),
        targets=(AuthorizedTarget(origin="https://staging.example.test"),),
        allowed_test_categories=modes,
    )


def test_passive_scope_plans_real_scanner_and_dependent_agent_review():
    plan = build_scan_plan(scope(("passive",)))
    scanner = next(task for task in plan.tasks if task.kind == "scanner" and task.status == "planned")
    reviewer = next(task for task in plan.tasks if task.kind == "agent" and task.status == "planned")
    assert scanner.tool_id == "passive_http_metadata"
    assert set(scanner.technique_ids) == {19, 23, 24, 40}
    assert reviewer.tool_id == "local_evidence_review"
    assert reviewer.depends_on == (scanner.task_id,)
    assert plan.coverage["planned_tasks"] == 2
    assert {4, 36, 41}.issubset(set(plan.unsupported_techniques))


def test_safe_dast_mode_plans_only_implemented_non_destructive_checks():
    plan = build_scan_plan(scope(("dast",)))
    scanner = next(
        task for task in plan.tasks
        if task.kind == "scanner" and task.status == "planned"
    )
    reviewer = next(
        task for task in plan.tasks
        if task.kind == "agent" and task.status == "planned"
    )
    assert scanner.tool_id == "safe_http_dast"
    assert set(scanner.technique_ids) == {23, 40}
    assert reviewer.depends_on == (scanner.task_id,)
    assert not any(
        task.status == "unsupported" and "dast" in task.tool_id
        for task in plan.tasks
    )
    assert {2, 14, 15, 24, 25, 26, 31, 34, 35}.issubset(
        set(plan.unsupported_techniques)
    )


def test_combined_passive_and_dast_modes_have_unique_task_ids():
    plan = build_scan_plan(scope(("passive", "dast")))
    task_ids = [task.task_id for task in plan.tasks]
    assert len(task_ids) == len(set(task_ids))
    assert {
        task.tool_id for task in plan.tasks
        if task.kind == "scanner" and task.status == "planned"
    } == {"passive_http_metadata", "safe_http_dast"}


def test_browser_scope_plans_playwright_surface_discovery_and_review():
    plan = build_scan_plan(scope(("browser", "staging")))
    scanner = next(
        task for task in plan.tasks
        if task.kind == "scanner" and task.status == "planned"
    )
    reviewer = next(
        task for task in plan.tasks
        if task.kind == "agent" and task.status == "planned"
    )
    assert scanner.tool_id == "browser_surface_discovery"
    assert scanner.technique_ids == ()
    assert scanner.depends_on == ()
    assert reviewer.depends_on == (scanner.task_id,)
    assert not any(
        task.status == "unsupported" and "browser" in task.tool_id
        for task in plan.tasks
    )


def test_authenticated_testing_requires_explicit_login_workflow_not_implicit_scan():
    plan = build_scan_plan(scope(("authenticated_testing",)))
    assert not any(
        task.tool_id == "browser_surface_discovery" and task.status == "planned"
        for task in plan.tasks
    )
    assert any(
        task.status == "unsupported" and "authenticated_testing" in task.tool_id
        for task in plan.tasks
    )


def test_unimplemented_mode_is_reported_not_silently_scanned():
    plan = build_scan_plan(scope(("sast",)))
    assert not any(task.status == "planned" for task in plan.tasks)
    assert all(task.status == "unsupported" for task in plan.tasks)


def test_confidence_is_capped_without_independent_verification():
    score = calculate_confidence(
        signal_strength=1, reproducibility=1, source_reliability=1,
        scope_valid=True, independently_verified=False,
    )
    assert score == 0.69


def test_invalid_scope_forces_zero_confidence():
    assert calculate_confidence(
        signal_strength=1, reproducibility=1, source_reliability=1,
        scope_valid=False, independently_verified=True,
    ) == 0


def test_evidence_hash_is_stable_and_bound_to_scan_target_and_check():
    args = dict(
        scan_id="scan-1", target_origin="https://staging.example.test",
        check_id="check-1", technique_id=40, details={"header": "server"},
    )
    first = evidence_fingerprint(**args)
    assert first == evidence_fingerprint(**args)
    assert first != evidence_fingerprint(**{**args, "scan_id": "scan-2"})


def test_evidence_rejects_secret_material():
    with pytest.raises(ValueError, match="credentials"):
        evidence_fingerprint(
            scan_id="scan-1", target_origin="https://staging.example.test",
            check_id="check-1", technique_id=40,
            details={"set-cookie": "session=secret"},
        )


def test_unverified_evidence_never_becomes_confirmed():
    result = normalize_evidence(
        scan_id="scan-1", target_origin="https://staging.example.test",
        check_id="check-1", technique_id=40, outcome="observed",
        details={"header": "server"}, signal_strength=1,
        reproducibility=1, source_reliability=1, scope_valid=True,
        independently_verified=False,
    )
    assert result.status == "potential"
    assert result.confidence == 0.69
    assert result.independent_verification == "not_verified"


def test_default_compose_starts_scan_worker_and_outbox_dispatcher():
    root = Path(__file__).resolve().parents[1]
    compose = (root / "docker-compose.yml").read_text()
    worker = compose.split("\n  worker:\n", 1)[1].split("\n  vuln-intel-worker:", 1)[0]
    assert "profiles:" not in worker
    assert "zyron_api.worker_main" in worker
    assert "worker:" in compose
    assert "profiles: [\"sandbox\"]" in compose


def test_scan_task_repository_is_idempotent_and_owner_scoped():
    root = Path(__file__).resolve().parents[1]
    source = (root / "apps/api/zyron_api/persistence/scan_tasks.py").read_text()
    assert "ON CONFLICT (scan_id, idempotency_key) DO NOTHING" in source
    assert "s.requested_by = %s" in source



def test_remediation_catalog_covers_all_requested_advanced_techniques():
    from zyron_api.scans.remediation import remediation_for

    expected = {14, 21, 22, 34, 35, 36, 37, 38, 39, 40, 41}
    assert all(remediation_for(technique_id) is not None for technique_id in expected)



def test_browser_scan_is_not_planned_without_staging_authorization():
    plan = build_scan_plan(scope(("browser",)))
    assert not any(
        task.tool_id == "browser_surface_discovery" and task.status == "planned"
        for task in plan.tasks
    )
    assert any(
        task.status == "unsupported" and "browser" in task.tool_id
        for task in plan.tasks
    )


def test_recon_scope_plans_reconnaissance_and_evidence_review() -> None:
    plan = build_scan_plan(scope(("recon",)))
    scanner = next(
        task for task in plan.tasks
        if task.kind == "scanner" and task.status == "planned"
    )
    reviewer = next(
        task for task in plan.tasks
        if task.kind == "agent" and task.status == "planned"
    )
    assert scanner.tool_id == "reconnaissance"
    assert reviewer.depends_on == (scanner.task_id,)


def test_recon_is_not_planned_without_explicit_recon_mode() -> None:
    plan = build_scan_plan(scope(("passive",)))
    assert not any(task.tool_id == "reconnaissance" for task in plan.tasks)
