"""Scope-aware planning and capability-based scanner selection.

The planner never infers authorization from a URL or scanner availability. It only
selects adapters whose mode is explicitly present in the immutable scope snapshot.
Unsupported techniques are surfaced in coverage instead of silently marked complete.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import Literal

from zyron_api.policy.scope import ScopeSnapshot
from zyron_api.security_testing.catalog import TECHNIQUES

TaskKind = Literal["scanner", "agent"]
TaskStatus = Literal["planned", "unsupported", "approval_required"]


@dataclass(frozen=True, slots=True)
class ScannerCapability:
    scanner_id: str
    display_name: str
    modes: frozenset[str]
    techniques: frozenset[int]
    safe_by_default: bool
    requires_staging: bool = False


@dataclass(frozen=True, slots=True)
class PlannedTask:
    task_id: str
    kind: TaskKind
    target_origin: str
    technique_ids: tuple[int, ...]
    tool_id: str
    status: TaskStatus
    reason: str
    depends_on: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class ScanPlan:
    scope_snapshot_id: str
    targets: tuple[str, ...]
    tasks: tuple[PlannedTask, ...]
    unsupported_techniques: tuple[int, ...]
    authorized_modes: tuple[str, ...]

    @property
    def coverage(self) -> dict[str, int]:
        return {
            "planned_tasks": sum(task.status == "planned" for task in self.tasks),
            "unsupported_tasks": sum(task.status == "unsupported" for task in self.tasks),
            "approval_required_tasks": sum(task.status == "approval_required" for task in self.tasks),
            "techniques_requested": len(self.unsupported_techniques) + len({
                technique for task in self.tasks for technique in task.technique_ids
            }),
            "techniques_unsupported": len(self.unsupported_techniques),
        }


# Only adapters implemented and wired into the worker are advertised as executable.
# The DAST adapter is intentionally non-destructive: CORS preflight + bounded
# API-schema discovery, with no credentials, payloads, state changes or redirects.
SCANNER_CAPABILITIES: tuple[ScannerCapability, ...] = (
    ScannerCapability(
        scanner_id="reconnaissance",
        display_name="Scope-bound DNS, CT, service and endpoint reconnaissance",
        modes=frozenset({"recon"}),
        techniques=frozenset(),
        safe_by_default=True,
    ),
    ScannerCapability(
        scanner_id="passive_http_metadata",
        display_name="Passive HTTP metadata and security-header scanner",
        modes=frozenset({"passive"}),
        techniques=frozenset({19, 23, 24, 40}),
        safe_by_default=True,
    ),
    ScannerCapability(
        scanner_id="safe_http_dast",
        display_name="Safe HTTP DAST: CORS preflight and API-schema exposure",
        modes=frozenset({"dast"}),
        techniques=frozenset({23, 40}),
        safe_by_default=True,
    ),
    ScannerCapability(
        scanner_id="browser_surface_discovery",
        display_name="Scope-enforced Playwright browser and API surface discovery",
        modes=frozenset({"browser"}),
        techniques=frozenset(),
        safe_by_default=True,
        requires_staging=True,
    ),
)


def build_scan_plan(snapshot: ScopeSnapshot) -> ScanPlan:
    """Create deterministic per-target tasks from a frozen authorized scope."""
    modes = frozenset(snapshot.allowed_test_categories)
    tasks: list[PlannedTask] = []
    planned_techniques: set[int] = set()

    for target in snapshot.targets:
        target_key = hashlib.sha256(target.origin.encode()).hexdigest()[:12]
        for capability in SCANNER_CAPABILITIES:
            if not capability.safe_by_default or not (capability.modes & modes):
                continue
            if capability.requires_staging and "staging" not in modes:
                continue
            techniques = tuple(sorted(capability.techniques))
            scanner_task_id = f"scan-{target_key}-{capability.scanner_id}"
            tasks.append(PlannedTask(
                task_id=scanner_task_id,
                kind="scanner",
                target_origin=target.origin,
                technique_ids=techniques,
                tool_id=capability.scanner_id,
                status="planned",
                reason="Explicit scope mode and implemented scanner capability match.",
            ))
            planned_techniques.update(techniques)
            tasks.append(PlannedTask(
                task_id=f"review-{target_key}-{capability.scanner_id}-evidence",
                kind="agent",
                target_origin=target.origin,
                technique_ids=techniques,
                tool_id="local_evidence_review",
                status="planned",
                reason="Review scanner evidence, calculate conservative confidence and attach remediation references.",
                depends_on=(scanner_task_id,),
            ))

    requested = {technique.id for technique in TECHNIQUES
                 if set(technique.modes) & set(modes)}
    unsupported = tuple(sorted(requested - planned_techniques))
    eligible_capabilities = tuple(
        capability for capability in SCANNER_CAPABILITIES
        if not capability.requires_staging or "staging" in modes
    )
    supported_modes = set().union(*(capability.modes for capability in eligible_capabilities)) | {"staging"}
    for target in snapshot.targets:
        for mode in sorted(modes - supported_modes):
            tasks.append(PlannedTask(
                task_id=f"unsupported-{hashlib.sha256(target.origin.encode()).hexdigest()[:12]}-{mode}",
                kind="scanner",
                target_origin=target.origin,
                technique_ids=(),
                tool_id=f"no_adapter_for_{mode}",
                status="unsupported",
                reason=f"No operational scanner adapter is registered for authorized mode '{mode}'.",
            ))

    return ScanPlan(
        scope_snapshot_id=snapshot.snapshot_id,
        targets=tuple(target.origin for target in snapshot.targets),
        tasks=tuple(tasks),
        unsupported_techniques=unsupported,
        authorized_modes=tuple(sorted(modes)),
    )
