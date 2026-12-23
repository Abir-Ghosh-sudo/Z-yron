"""Composable security validation primitives with fail-closed authorization.

Adapters are injected by the deployment. This module never performs exploit traffic,
never invents identities, and never treats a single heuristic as a confirmed finding.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from collections.abc import Awaitable, Callable, Mapping, Sequence
from typing import Any, Protocol

from zyron_api.security_testing.models import SourceFile
from zyron_api.security_testing.sast import analyze_source_files


@dataclass(frozen=True, slots=True)
class ValidationContext:
    project_id: str
    scope_id: str
    authorization_attested: bool
    staging_only: bool
    rate_limit_per_minute: int

    def enforce(self) -> None:
        if not self.project_id or not self.scope_id or not self.authorization_attested:
            raise PermissionError("A current attested project scope is required")
        if not self.staging_only:
            raise PermissionError("Active validation is restricted to an explicitly designated staging target")
        if not 1 <= self.rate_limit_per_minute <= 60:
            raise ValueError("Validation rate must be between 1 and 60 requests per minute")


@dataclass(frozen=True, slots=True)
class AdapterResult:
    adapter: str
    technique_id: int
    outcome: str
    evidence: Mapping[str, Any]
    confidence: float


class StagingAdapter(Protocol):
    name: str
    technique_ids: frozenset[int]

    async def validate(self, context: ValidationContext, target: str) -> AdapterResult:
        """Perform a non-destructive, adapter-specific staging check."""


class IdentityProbe(Protocol):
    async def fetch(self, identity: str, resource: str) -> Mapping[str, Any]:
        """Fetch a harmless resource using an already provisioned test identity."""


def _fingerprint(value: Any) -> str:
    safe = repr(value).encode("utf-8", errors="replace")
    return hashlib.sha256(safe).hexdigest()


async def compare_identity_access(
    *, context: ValidationContext, probe: IdentityProbe, owner_identity: str,
    other_identity: str, resource: str,
) -> AdapterResult:
    """Compare two pre-provisioned test principals without attempting privilege changes."""
    context.enforce()
    if not owner_identity or not other_identity or owner_identity == other_identity:
        raise ValueError("Two distinct provisioned test identities are required")
    if not resource.startswith("/") or resource.startswith("//") or ".." in resource.split("/"):
        raise ValueError("Resource must be a normalized relative path")
    owner = await probe.fetch(owner_identity, resource)
    other = await probe.fetch(other_identity, resource)
    owner_allowed = bool(owner.get("authorized"))
    other_allowed = bool(other.get("authorized"))
    # An unauthorized principal receiving the same protected body is a strong signal,
    # but this remains a potential finding until the application policy is independently known.
    leaked = owner_allowed and not other_allowed and _fingerprint(owner.get("body")) == _fingerprint(other.get("body"))
    return AdapterResult(
        adapter="controlled-identity-differential", technique_id=16,
        outcome="potential_cross_identity_exposure" if leaked else "no_differential_exposure_observed",
        evidence={"resource": resource, "owner_authorized": owner_allowed,
                  "other_authorized": other_allowed, "body_fingerprint_equal": leaked},
        confidence=0.72 if leaked else 0.45,
    )


def verify_evidence(result: AdapterResult, *, expected_adapter: str,
                    expected_technique_id: int) -> tuple[bool, str]:
    """Independently validate provenance, bounds, and evidence shape."""
    if result.adapter != expected_adapter or result.technique_id != expected_technique_id:
        return False, "adapter_or_technique_mismatch"
    if not 1 <= result.technique_id <= 40 or not 0 <= result.confidence <= 1:
        return False, "invalid_numeric_bounds"
    if result.outcome not in {"confirmed_by_adapter", "potential_cross_identity_exposure",
                              "no_differential_exposure_observed", "inconclusive"}:
        return False, "unknown_outcome"
    if not isinstance(result.evidence, Mapping) or not result.evidence:
        return False, "missing_evidence"
    if len(repr(result.evidence)) > 16_384:
        return False, "evidence_too_large"
    return True, "verified_adapter_provenance"


def analyze_polyglot_source(files: Sequence[SourceFile]) -> list[dict[str, Any]]:
    """Perform bounded syntax-aware Python AST and conservative cross-language token analysis.

    JavaScript/TypeScript, Java, and Go are never executed or compiled. Their findings
    require recognizable source constructs and remain potential indicators.
    """
    python_findings = analyze_source_files(list(files))
    output: list[dict[str, Any]] = [
        {"rule_id": item.rule_id, "technique_id": item.technique_id,
         "path": item.evidence.file, "line": item.evidence.line,
         "confidence": item.confidence, "status": "potential",
         "evidence": item.evidence.excerpt, "title": item.title}
        for item in python_findings
    ]
    patterns: tuple[tuple[str, int, re.Pattern[str], float, str], ...] = (
        ("ZY-POLY-SQL-001", 1, re.compile(r"(?:query|execute)\s*\(\s*[`'\"](?:SELECT|UPDATE|DELETE)[^\n]{0,180}(?:\$\{|\+\s*[A-Za-z_$])", re.I), .58, "Possible dynamic SQL construction"),
        ("ZY-POLY-XSS-001", 2, re.compile(r"(?:innerHTML\s*=|dangerouslySetInnerHTML|\.html\s*\()", re.I), .66, "Potential unsafe HTML rendering sink"),
        ("ZY-POLY-CMD-001", 11, re.compile(r"(?:Runtime\.getRuntime\(\)\.exec|ProcessBuilder\s*\(|exec\.Command\s*\()", re.I), .68, "Process execution API requires input-flow review"),
        ("ZY-POLY-EVAL-001", 5, re.compile(r"\b(?:eval|new Function)\s*\(", re.I), .72, "Dynamic evaluation API is present"),
        ("ZY-POLY-SSRF-001", 4, re.compile(r"(?:fetch|axios\.(?:get|post)|http\.Get)\s*\(\s*(?:req\.|request\.|userInput|user_input)", re.I), .52, "Potential request-controlled outbound URL"),
        ("ZY-POLY-XXE-001", 9, re.compile(r"(?:DocumentBuilderFactory|SAXParserFactory|xml\.NewDecoder)\b", re.I), .42, "XML parser use requires secure-feature review"),
        ("ZY-POLY-DESER-001", 13, re.compile(r"(?:ObjectInputStream|yaml\.Unmarshal|gob\.NewDecoder)", re.I), .42, "Deserialization API requires trust-boundary review"),
    )
    for source in files:
        suffix = source.path.rsplit(".", 1)[-1].lower() if "." in source.path else ""
        if suffix not in {"js", "jsx", "ts", "tsx", "java", "go"}:
            continue
        for number, line in enumerate(source.content.splitlines(), 1):
            for rule_id, technique_id, pattern, confidence, title in patterns:
                if pattern.search(line):
                    output.append({"rule_id": rule_id, "technique_id": technique_id,
                                   "path": source.path, "line": number,
                                   "confidence": confidence, "status": "potential",
                                   "evidence": line.strip()[:300], "title": title})
    unique: dict[tuple[str, str, int], dict[str, Any]] = {}
    for item in output:
        unique.setdefault((item["rule_id"], item["path"], item["line"]), item)
    return sorted(unique.values(), key=lambda item: (item["path"], item["line"], item["rule_id"]))


async def run_validation_pipeline(
    *, context: ValidationContext, files: Sequence[SourceFile], targets: Sequence[str],
    adapters: Sequence[StagingAdapter],
    sandbox_review: Callable[[Sequence[SourceFile]], Awaitable[Mapping[str, Any]]] | None = None,
) -> dict[str, Any]:
    """Compose source analysis, injected staging adapters, and optional sandbox review."""
    context.enforce()
    if len(files) > 200 or len(targets) > 20:
        raise ValueError("Pipeline input exceeds configured bounds")
    static = analyze_polyglot_source(files)
    dynamic: list[dict[str, Any]] = []
    for target in targets:
        if not target.startswith("https://"):
            raise ValueError("Staging targets must use HTTPS")
        for adapter in adapters:
            if not adapter.technique_ids or any(i < 1 or i > 40 for i in adapter.technique_ids):
                raise ValueError("Adapter declared invalid technique identifiers")
            result = await adapter.validate(context, target)
            valid, reason = verify_evidence(result, expected_adapter=adapter.name,
                                            expected_technique_id=result.technique_id)
            if result.technique_id not in adapter.technique_ids:
                valid, reason = False, "adapter_technique_not_declared"
            dynamic.append({"adapter": result.adapter, "technique_id": result.technique_id,
                            "outcome": result.outcome, "confidence": result.confidence,
                            "evidence": dict(result.evidence), "verified": valid,
                            "verification_reason": reason})
    sandbox = await sandbox_review(files) if sandbox_review is not None else None
    return {"project_id": context.project_id, "scope_id": context.scope_id,
            "static_findings": static, "dynamic_results": dynamic,
            "sandbox_review": sandbox, "execution": "adapter-driven-authorized-staging",
            "limitations": ["No adapter is bundled for exploit-class validation by default.",
                            "Authentication and authorization probes require provisioned test identities.",
                            "HTTP smuggling, cache poisoning and race tests require isolated lab adapters.",
                            "All static findings remain potential until independently verified."]}
