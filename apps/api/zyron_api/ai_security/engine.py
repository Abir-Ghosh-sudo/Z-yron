"""Evidence-first AI security assessment pipeline for explicitly authorized projects.

The pipeline is deterministic by default and exposes a provider protocol for BYOAI
reasoning. It never expands project scope, executes submitted code, or contacts targets.
"""
from __future__ import annotations

import ast
import hashlib
import json
import re
from collections import defaultdict
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import asdict, dataclass
from typing import Any, Protocol
from uuid import uuid4

from zyron_api.security_testing.models import SourceFile

_MAX_FILES = 200
_MAX_TOTAL_BYTES = 2_000_000
_MAX_FINDINGS = 500
_ALLOWED_SEVERITIES = {"info", "low", "medium", "high", "critical"}
_MANIFESTS = {
    "requirements.txt", "pyproject.toml", "poetry.lock", "package.json",
    "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "go.mod", "go.sum",
    "pom.xml", "build.gradle", "Cargo.toml", "Cargo.lock",
}
_ROUTE_DECORATORS = {"get", "post", "put", "patch", "delete", "route", "api_route"}
_SENSITIVE_NAMES = re.compile(
    r"(?:password|passwd|secret|token|api[_-]?key|credential|private[_-]?key)", re.I
)
_SINKS: tuple[tuple[str, str, str, str, float], ...] = (
    ("sql-dynamic", "injection", "high", r"(?:(?:execute|executemany)\s*\([^\n]*(?:%s|\+|\.format\(|f[\"'])|(?:SELECT|UPDATE|DELETE|INSERT)[^\n]*(?:\+|\.format\(|f[\"']))", .76),
    ("html-sink", "xss", "high", r"(?:innerHTML\s*=|dangerouslySetInnerHTML|Markup\s*\()", .72),
    ("process-exec", "command_injection", "high", r"(?:os\.system|subprocess\.(?:run|Popen|call)|Runtime\.getRuntime\(\)\.exec|exec\.Command)\s*\(", .74),
    ("outbound-request", "ssrf", "medium", r"(?:requests\.(?:get|post)|httpx\.(?:get|post)|fetch)\s*\(", .48),
    ("unsafe-deserialization", "deserialization", "high", r"(?:pickle\.loads|yaml\.load\s*\(|ObjectInputStream)", .70),
    ("xml-parser", "xxe", "medium", r"(?:etree\.parse|DocumentBuilderFactory|SAXParserFactory)", .42),
)
_RULES = {item[0]: item for item in _SINKS}


@dataclass(frozen=True, slots=True)
class Signal:
    signal_id: str
    rule_id: str
    category: str
    severity: str
    confidence: float
    path: str
    line: int
    excerpt: str
    source: str = "static-analysis"


@dataclass(frozen=True, slots=True)
class RouteInfo:
    path: str
    method: str
    file: str
    line: int
    handler: str


@dataclass(frozen=True, slots=True)
class CodeIntelligence:
    files: tuple[str, ...]
    languages: tuple[str, ...]
    routes: tuple[RouteInfo, ...]
    dependencies: tuple[str, ...]
    signals: tuple[Signal, ...]
    trust_boundaries: tuple[dict[str, Any], ...]
    data_flow_hints: tuple[dict[str, Any], ...]
    architecture_summary: str


@dataclass(frozen=True, slots=True)
class AssessmentTask:
    task_id: str
    specialist: str
    objective: str
    inputs: tuple[str, ...]
    approval_required: bool = False


@dataclass(frozen=True, slots=True)
class AssessmentPlan:
    plan_id: str
    project_id: str
    scope_snapshot_id: str
    authorized_targets: tuple[str, ...]
    tasks: tuple[AssessmentTask, ...]
    excluded_actions: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Hypothesis:
    fingerprint: str
    category: str
    title: str
    severity: str
    confidence: float
    signal_ids: tuple[str, ...]
    rationale: str
    status: str = "potential"


@dataclass(frozen=True, slots=True)
class Verification:
    fingerprint: str
    verdict: str
    confidence: float
    checks: tuple[str, ...]
    limitations: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Remediation:
    fingerprint: str
    strategy: str
    patch_guidance: str
    validation_steps: tuple[str, ...]
    auto_applied: bool = False


@dataclass(frozen=True, slots=True)
class RegressionResult:
    fingerprint: str
    status: str
    before_present: bool
    after_present: bool
    tests_passed: bool | None
    details: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class AgentOpinion:
    agent_id: str
    fingerprint: str
    verdict: str
    confidence: float
    evidence_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Consensus:
    fingerprint: str
    verdict: str
    confidence: float
    supporting_agents: tuple[str, ...]
    dissenting_agents: tuple[str, ...]
    rationale: str


class ReasoningProvider(Protocol):
    """Optional BYOAI adapter. Provider output is advisory and must pass local checks."""

    async def reason(self, *, task: str, context: Mapping[str, Any]) -> Mapping[str, Any]:
        """Return structured JSON-like reasoning; the caller validates every field."""


RegressionRunner = Callable[[Sequence[SourceFile], Sequence[str]], Awaitable[bool]]


def _fingerprint(category: str, path: str, line: int, excerpt: str) -> str:
    raw = f"{category}:{path}:{line}:{excerpt.strip()}".encode()
    return hashlib.sha256(raw).hexdigest()[:32]


def _validate_files(files: Sequence[SourceFile]) -> None:
    if not 1 <= len(files) <= _MAX_FILES:
        raise ValueError("Source bundle must contain between 1 and 200 files")
    paths = [item.path for item in files]
    if len(paths) != len(set(paths)):
        raise ValueError("Duplicate source paths are not allowed")
    if sum(len(item.content.encode("utf-8")) for item in files) > _MAX_TOTAL_BYTES:
        raise ValueError("Source bundle exceeds the 2 MB analysis limit")


def _language(path: str) -> str:
    suffix = path.rsplit(".", 1)[-1].lower() if "." in path else ""
    return {
        "py": "python", "js": "javascript", "jsx": "javascript",
        "ts": "typescript", "tsx": "typescript", "java": "java",
        "go": "go", "rs": "rust", "php": "php", "rb": "ruby",
    }.get(suffix, "configuration" if path.rsplit("/", 1)[-1] in _MANIFESTS else "unknown")


def _python_routes(source: SourceFile) -> list[RouteInfo]:
    if not source.path.endswith(".py"):
        return []
    try:
        tree = ast.parse(source.content, filename=source.path)
    except (SyntaxError, ValueError):
        return []
    routes: list[RouteInfo] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in node.decorator_list:
            if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
                continue
            if decorator.func.attr.lower() not in _ROUTE_DECORATORS:
                continue
            if not decorator.args or not isinstance(decorator.args[0], ast.Constant):
                continue
            path = decorator.args[0].value
            if not isinstance(path, str) or not path.startswith("/") or len(path) > 300:
                continue
            method = decorator.func.attr.upper().replace("API_ROUTE", "ANY").replace("ROUTE", "ANY")
            routes.append(RouteInfo(path, method, source.path, node.lineno, node.name))
    return routes


def _source_signals(source: SourceFile) -> list[Signal]:
    findings: list[Signal] = []
    lines = source.content.splitlines()
    for number, line in enumerate(lines, 1):
        for rule_id, category, severity, pattern, confidence in _SINKS:
            if re.search(pattern, line, re.I):
                excerpt = line.strip()[:280]
                findings.append(Signal(
                    _fingerprint(category, source.path, number, excerpt), rule_id,
                    category, severity, confidence, source.path, number, excerpt,
                ))
        if _SENSITIVE_NAMES.search(line) and re.search(r"(?i)(?:=|:).*[\"'][^\"]{8,}[\"']", line):
            excerpt = line.strip()[:280]
            findings.append(Signal(
                _fingerprint("possible-secret", source.path, number, excerpt),
                "possible-secret", "secret_exposure", "high", .62,
                source.path, number, excerpt,
            ))
    if source.path.endswith(".py"):
        try:
            tree = ast.parse(source.content, filename=source.path)
        except (SyntaxError, ValueError):
            return findings
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = node.func.id if isinstance(node.func, ast.Name) else (
                    node.func.attr if isinstance(node.func, ast.Attribute) else ""
                )
                if name in {"eval", "exec"}:
                    excerpt = ast.get_source_segment(source.content, node) or name
                    findings.append(Signal(
                        _fingerprint("dynamic-evaluation", source.path, node.lineno, excerpt),
                        "dynamic-evaluation", "code_injection", "high", .70,
                        source.path, node.lineno, excerpt[:280],
                    ))
    return findings


def build_code_intelligence(files: Sequence[SourceFile]) -> CodeIntelligence:
    """Build a bounded static architecture map; submitted code is never executed."""
    _validate_files(files)
    routes: list[RouteInfo] = []
    signals: list[Signal] = []
    dependencies: set[str] = set()
    boundaries: list[dict[str, Any]] = []
    flows: list[dict[str, Any]] = []
    languages = {_language(item.path) for item in files}
    for source in files:
        routes.extend(_python_routes(source))
        signals.extend(_source_signals(source))
        basename = source.path.rsplit("/", 1)[-1]
        if basename in _MANIFESTS:
            dependencies.add(basename)
        for number, line in enumerate(source.content.splitlines(), 1):
            stripped = line.strip()
            if re.search(r"(?i)(?:request\.(?:json|form|args)|req\.(?:body|query)|r\.URL\.Query)", line):
                boundaries.append({"file": source.path, "line": number, "kind": "untrusted-input", "excerpt": stripped[:180]})
            if re.search(r"(?i)(?:database|\.execute\(|\.query\(|subprocess|innerHTML|fetch\()", line):
                flows.append({"file": source.path, "line": number, "kind": "sensitive-sink", "excerpt": stripped[:180]})
    for source in files:
        if source.path.rsplit("/", 1)[-1] in {"package.json", "pyproject.toml", "requirements.txt", "go.mod", "Cargo.toml"}:
            for line in source.content.splitlines()[:5000]:
                match = re.match(r"\s*([A-Za-z0-9_.@/-]+)(?:\s*[=<>~!]|\s*:)", line)
                if match:
                    dependencies.add(match.group(1)[:120])
    signals = list({item.signal_id: item for item in signals}.values())[:_MAX_FINDINGS]
    return CodeIntelligence(
        tuple(item.path for item in files), tuple(sorted(languages)), tuple(routes[:1000]),
        tuple(sorted(dependencies)[:2000]), tuple(signals),
        tuple(boundaries[:2000]), tuple(flows[:2000]),
        f"Analyzed {len(files)} supplied files across {len(languages)} language categories; "
        f"found {len(routes)} Python route declarations, {len(dependencies)} dependency "
        f"identifiers and {len(signals)} potential source indicators.",
    )


def create_assessment_plan(
    *, project_id: str, scope_snapshot_id: str, authorized_targets: Sequence[str],
    intelligence: CodeIntelligence,
) -> AssessmentPlan:
    """Create deterministic tasks constrained to the supplied immutable scope."""
    if not project_id or not scope_snapshot_id:
        raise ValueError("Project and immutable scope snapshot are required")
    if len(authorized_targets) > 100:
        raise ValueError("Authorized target list exceeds 100 entries")
    targets = tuple(dict.fromkeys(
        item.strip() for item in authorized_targets
        if isinstance(item, str) and item.strip() and len(item) <= 500
    ))
    tasks = (
        AssessmentTask("planning", "planner", "Build a project architecture map and scope-bound assessment plan.", ("scope", "project_metadata")),
        AssessmentTask("code-intelligence", "code_intelligence", "Map source files, dependencies, routes, trust boundaries and data-flow hints.", ("files", "routes", "dependencies", "trust_boundaries", "data_flow")),
        AssessmentTask("vulnerability-reasoning", "vulnerability_analyst", "Correlate weak signals into testable vulnerability hypotheses.", ("signals", "trust_boundaries")),
        AssessmentTask("evidence-verification", "evidence_validator", "Independently re-check each hypothesis against source evidence.", ("hypotheses",)),
        AssessmentTask("remediation", "remediation", "Prepare minimal, reviewable remediation guidance.", ("verified_findings",)),
        AssessmentTask("regression", "regression", "Re-run static checks and optional approved test suite after a proposed fix.", ("before", "after")),
        AssessmentTask("consensus", "consensus", "Combine independent evidence and preserve disagreement.", ("opinions",)),
    )
    return AssessmentPlan(
        str(uuid4()), project_id, scope_snapshot_id, targets, tasks,
        ("No scope expansion", "No remote network probing", "No source-code execution",
         "No automatic file modification", "No destructive or exploit payloads"),
    )


def reason_vulnerabilities(intelligence: CodeIntelligence) -> list[Hypothesis]:
    """Correlate signals; a single weak indicator remains a potential hypothesis."""
    groups: dict[str, list[Signal]] = defaultdict(list)
    for signal in intelligence.signals:
        groups[signal.category].append(signal)
    hypotheses: list[Hypothesis] = []
    for category, signals in sorted(groups.items()):
        unique_files = {item.path for item in signals}
        has_input = any(
            boundary["file"] in unique_files for boundary in intelligence.trust_boundaries
        )
        score = min(.95, max(item.confidence for item in signals) + min(.18, .06 * (len(signals) - 1)) + (.08 if has_input else 0))
        severity = max((item.severity for item in signals), key=lambda value: ["info", "low", "medium", "high", "critical"].index(value))
        hypotheses.append(Hypothesis(
            hashlib.sha256((category + ":" + ":".join(sorted(item.signal_id for item in signals))).encode()).hexdigest()[:32],
            category, f"Potential {category.replace('_', ' ')} weakness", severity,
            round(score, 3), tuple(item.signal_id for item in signals),
            f"{len(signals)} source indicator(s) across {len(unique_files)} file(s); "
            f"{'an untrusted-input boundary is present in the same file' if has_input else 'input-to-sink flow is not proven'}.",
        ))
    return hypotheses[:_MAX_FINDINGS]


def verify_hypothesis_independently(
    hypothesis: Hypothesis, intelligence: CodeIntelligence,
) -> Verification:
    """Re-derive evidence from source signals without trusting the proposing agent."""
    index = {item.signal_id: item for item in intelligence.signals}
    evidence = [index[item] for item in hypothesis.signal_ids if item in index]
    if not evidence:
        return Verification(hypothesis.fingerprint, "rejected", 0.0, ("no_source_evidence",), ("Original evidence identifiers were not found in the supplied source bundle.",))
    if any(item.category != hypothesis.category for item in evidence):
        return Verification(hypothesis.fingerprint, "rejected", 0.0, ("category_mismatch",), ())
    paths = {item.path for item in evidence}
    boundary = any(item["file"] in paths for item in intelligence.trust_boundaries)
    score = min(1.0, (sum(item.confidence for item in evidence) / len(evidence)) + (.08 if boundary else 0))
    checks = ["evidence_ids_resolved", "category_recomputed", "source_paths_revalidated"]
    if boundary:
        checks.append("untrusted_input_boundary_correlated")
    limitations = ["Static source evidence cannot prove runtime exploitability."]
    if not boundary:
        limitations.append("No matching untrusted-input boundary was established.")
    verdict = "supported_potential" if score >= .55 else "inconclusive"
    return Verification(hypothesis.fingerprint, verdict, round(score, 3), tuple(checks), tuple(limitations))


def propose_remediation(hypothesis: Hypothesis, verification: Verification) -> Remediation:
    """Return conservative, category-specific patch guidance; never edits project files."""
    if verification.verdict != "supported_potential":
        return Remediation(hypothesis.fingerprint, "manual_review", "Do not patch automatically; collect more context and validate the data flow.", ("Add a focused regression test.", "Review the trust boundary."), False)
    guidance = {
        "injection": "Replace string-built queries with parameterized statements; bind every untrusted value as a parameter.",
        "xss": "Use context-aware output encoding and safe templating; avoid raw HTML sinks for untrusted values.",
        "command_injection": "Avoid shell execution; use fixed executables with argument arrays, shell disabled, and strict input allowlists.",
        "ssrf": "Resolve destinations through an allowlist, block private/link-local ranges after DNS resolution, and re-check redirects.",
        "deserialization": "Do not deserialize untrusted native object formats; use a strict schema-validated data format.",
        "xxe": "Disable external entities and DTD processing; use a hardened parser configuration.",
        "secret_exposure": "Remove the secret from source, rotate it, and load it from a secret manager or environment injection.",
        "code_injection": "Remove dynamic evaluation; use a constrained parser or explicit operation mapping.",
    }.get(hypothesis.category, "Apply the smallest context-aware fix and preserve authorization and input validation.")
    return Remediation(hypothesis.fingerprint, "human-reviewed-minimal-fix", guidance, ("Add a failing regression test first.", "Apply the minimal patch.", "Run the focused test and full suite.", "Re-run source analysis."), False)


async def run_regression(
    *, before: Sequence[SourceFile], after: Sequence[SourceFile],
    hypothesis: Hypothesis, runner: RegressionRunner | None = None,
) -> RegressionResult:
    """Compare source indicators and optionally invoke a user-provided safe test runner."""
    before_intel = build_code_intelligence(before)
    after_intel = build_code_intelligence(after)
    before_ids = {item.signal_id for item in before_intel.signals}
    before_present = any(item in before_ids for item in hypothesis.signal_ids)
    after_present = any(item.category == hypothesis.category for item in after_intel.signals)
    test_result = await runner(after, hypothesis.signal_ids) if runner is not None else None
    if after_present:
        status = "regression_detected"
    elif test_result is False:
        status = "tests_failed"
    elif test_result is True:
        status = "static_indicator_removed_and_tests_passed"
    else:
        status = "static_indicator_removed_tests_not_run"
    return RegressionResult(
        hypothesis.fingerprint, status, before_present, after_present, test_result,
        ("Source analysis was repeated on the proposed post-fix bundle.",
         "A removed static indicator does not by itself prove the vulnerability is fixed."),
    )


def build_consensus(
    hypothesis: Hypothesis, opinions: Sequence[AgentOpinion],
) -> Consensus:
    """Weighted evidence consensus; duplicate agents and unsupported evidence do not count."""
    unique: dict[str, AgentOpinion] = {}
    allowed = {"supported", "rejected", "inconclusive"}
    evidence_ids = set(hypothesis.signal_ids)
    for opinion in opinions:
        if opinion.fingerprint != hypothesis.fingerprint or opinion.verdict not in allowed:
            continue
        if not 0 <= opinion.confidence <= 1 or opinion.agent_id in unique:
            continue
        if not set(opinion.evidence_ids).issubset(evidence_ids):
            continue
        unique[opinion.agent_id] = opinion
    if not unique:
        return Consensus(hypothesis.fingerprint, "inconclusive", 0.0, (), (), "No valid independent opinions were supplied.")
    weighted = {"supported": 1.0, "inconclusive": .5, "rejected": 0.0}
    total = sum(item.confidence for item in unique.values())
    score = sum(weighted[item.verdict] * item.confidence for item in unique.values()) / total if total else .5
    supporting = tuple(sorted(key for key, value in unique.items() if value.verdict == "supported"))
    dissenting = tuple(sorted(key for key, value in unique.items() if value.verdict == "rejected"))
    verdict = "supported_potential" if score >= .7 and len(supporting) >= 2 else (
        "rejected" if score <= .3 else "inconclusive"
    )
    return Consensus(hypothesis.fingerprint, verdict, round(score, 3), supporting, dissenting,
                     f"{len(unique)} unique agent opinion(s); {len(supporting)} support and {len(dissenting)} dissent.")


async def run_assessment_pipeline(
    *, project_id: str, scope_snapshot_id: str, authorized_targets: Sequence[str],
    files: Sequence[SourceFile], provider: ReasoningProvider | None = None,
) -> dict[str, Any]:
    """Run all seven stages with deterministic safeguards and optional advisory BYOAI."""
    intelligence = build_code_intelligence(files)
    plan = create_assessment_plan(
        project_id=project_id, scope_snapshot_id=scope_snapshot_id,
        authorized_targets=authorized_targets, intelligence=intelligence,
    )
    hypotheses = reason_vulnerabilities(intelligence)
    verifications = [verify_hypothesis_independently(item, intelligence) for item in hypotheses]
    remediation = [
        propose_remediation(item, verification)
        for item, verification in zip(hypotheses, verifications, strict=True)
    ]
    opinions: list[AgentOpinion] = []
    for item, verification in zip(hypotheses, verifications, strict=True):
        opinions.append(AgentOpinion("vulnerability_analyst", item.fingerprint,
                                     "supported" if item.confidence >= .55 else "inconclusive",
                                     item.confidence, item.signal_ids))
        opinions.append(AgentOpinion("evidence_validator", item.fingerprint,
                                     "supported" if verification.verdict == "supported_potential" else "inconclusive",
                                     verification.confidence, item.signal_ids))
    consensus = [build_consensus(item, [op for op in opinions if op.fingerprint == item.fingerprint]) for item in hypotheses]
    provider_note = "not_configured"
    if provider is not None:
        # BYOAI may enrich summaries, but cannot alter scope, verdicts, or evidence.
        try:
            advisory = await provider.reason(
                task="Summarize this authorized source-only security assessment. Do not claim exploitability.",
                context={"architecture": intelligence.architecture_summary,
                         "hypotheses": [asdict(item) for item in hypotheses[:50]]},
            )
            json.dumps(advisory, allow_nan=False)
            provider_note = "advisory_summary_received"
        except Exception:
            provider_note = "provider_unavailable_deterministic_results_retained"
    return {
        "project_id": project_id,
        "scope_snapshot_id": scope_snapshot_id,
        "plan": asdict(plan),
        "code_intelligence": {
            **asdict(intelligence),
            "routes": [asdict(item) for item in intelligence.routes],
            "signals": [asdict(item) for item in intelligence.signals],
        },
        "hypotheses": [asdict(item) for item in hypotheses],
        "verifications": [asdict(item) for item in verifications],
        "remediations": [asdict(item) for item in remediation],
        "consensus": [asdict(item) for item in consensus],
        "regression": {
            "available": True,
            "execution": "requires_explicit_before_after_source_bundles_and_optional_test_runner",
        },
        "provider": provider_note,
        "execution": "deterministic_source_only_with_optional_byoai_advisory",
        "limitations": [
            "No source code is executed and no target network requests are made.",
            "Language-aware route extraction currently supports Python; other languages remain inventory-only.",
            "Signals are heuristic indicators and must not be presented as confirmed vulnerabilities.",
            "Remediation is guidance only; no files are modified.",
            "Regression requires a separately supplied post-fix source bundle and optional test runner.",
            "Provider output is advisory and cannot override authorization, evidence, or verdicts.",
        ],
    }


def validate_patch_artifacts(
    raw_output: Mapping[str, Any], allowed_paths: Sequence[str],
) -> list[dict[str, Any]]:
    """Validate agent-proposed single-file unified diffs without applying them."""
    allowed = set(allowed_paths)
    raw_patches = raw_output.get("patches", [])
    if not isinstance(raw_patches, list):
        return [{"status": "rejected", "reason": "patches_must_be_an_array"}]
    validated: list[dict[str, Any]] = []
    for item in raw_patches[:50]:
        if not isinstance(item, Mapping):
            validated.append({"status": "rejected", "reason": "patch_entry_must_be_an_object"})
            continue
        path = item.get("path")
        diff = item.get("unified_diff")
        rationale = item.get("rationale", "")
        if (
            not isinstance(path, str) or not path or path.startswith(("/", "\\"))
            or "\\\\" in path or any(part in {"", ".", ".."} for part in path.split("/"))
            or path not in allowed
        ):
            validated.append({"status": "rejected", "reason": "path_outside_supplied_source_bundle"})
            continue
        if not isinstance(diff, str) or len(diff.encode("utf-8")) > 65_536 or "\\x00" in diff:
            validated.append({"status": "rejected", "reason": "invalid_or_oversized_diff", "path": path})
            continue
        lines = diff.splitlines()
        if len(lines) < 3 or not lines[0].startswith("--- ") or not lines[1].startswith("+++ "):
            validated.append({"status": "rejected", "reason": "unified_diff_headers_required", "path": path})
            continue
        old_path = lines[0][4:].split("\\t", 1)[0]
        new_path = lines[1][4:].split("\\t", 1)[0]
        if old_path != f"a/{path}" or new_path != f"b/{path}" or not any(line.startswith("@@ ") for line in lines[2:]):
            validated.append({"status": "rejected", "reason": "diff_must_modify_only_the_declared_existing_file", "path": path})
            continue
        if any(line.startswith(("--- ", "+++ ")) for line in lines[2:]):
            validated.append({"status": "rejected", "reason": "multi_file_diff_not_allowed", "path": path})
            continue
        validated.append({
            "status": "accepted_for_human_review",
            "path": path,
            "unified_diff": diff,
            "rationale": rationale[:1000] if isinstance(rationale, str) else "",
            "auto_applied": False,
        })
    return validated


def collect_live_agent_consensus(
    hypotheses: Sequence[Hypothesis], stage_outputs: Mapping[str, Mapping[str, Any]],
) -> list[Consensus]:
    """Accept only schema-valid, evidence-linked opinions from distinct live specialists."""
    by_fingerprint: dict[str, list[AgentOpinion]] = defaultdict(list)
    valid_agents = {"vulnerability_analyst", "evidence_validator", "consensus"}
    for agent_id, output in stage_outputs.items():
        if agent_id not in valid_agents or not isinstance(output, Mapping):
            continue
        opinions = output.get("opinions", [])
        if not isinstance(opinions, list):
            continue
        for raw in opinions[:200]:
            if not isinstance(raw, Mapping):
                continue
            fingerprint = raw.get("fingerprint")
            verdict = raw.get("verdict")
            confidence = raw.get("confidence")
            evidence_ids = raw.get("evidence_ids")
            if not isinstance(fingerprint, str) or verdict not in {"supported", "rejected", "inconclusive"}:
                continue
            if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) or not 0 <= confidence <= 1:
                continue
            if (
                not isinstance(evidence_ids, list)
                or not evidence_ids
                or any(not isinstance(value, str) or not value for value in evidence_ids)
            ):
                continue
            by_fingerprint[fingerprint].append(AgentOpinion(
                agent_id, fingerprint, verdict, float(confidence), tuple(evidence_ids),
            ))
    return [
        build_consensus(item, by_fingerprint.get(item.fingerprint, ()))
        for item in hypotheses
    ]
