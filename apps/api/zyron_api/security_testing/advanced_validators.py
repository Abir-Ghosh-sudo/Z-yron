"""Evidence-first validators for advanced security techniques.

Adapters consume bounded observations collected by an authorized harness. They do
not send traffic, resolve DNS, mutate application state, or execute exploit payloads.
A finding is confirmed only when an independent verifier reproduces the invariant
violation from separately supplied verification observations.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, ClassVar


TECHNIQUES: dict[str, int] = {
    "sqli": 1, "xss": 2, "ssrf": 4, "ssti": 5, "command_injection": 11,
    "jwt": 21, "oauth": 22, "privilege_escalation": 39,
    "request_smuggling": 14, "cache_poisoning": 34,
    "cache_deception": 35, "subdomain_takeover": 36,
    "race_condition": 37, "business_logic": 38,
    "dns_rebinding": 41, "information_disclosure": 40,
}


class ValidationInputError(ValueError):
    """An observation is incomplete, oversized, or outside the authorized scope."""


@dataclass(frozen=True, slots=True)
class AuthorizedContext:
    project_id: str
    scope_id: str
    target: str
    authorized: bool
    staging: bool = True

    def validate(self) -> None:
        if not self.project_id or not self.scope_id or not self.target:
            raise ValidationInputError("project, scope, and target are required")
        if not self.authorized:
            raise ValidationInputError("explicit authorization is required")
        if not self.staging:
            raise ValidationInputError("explicit staging authorization is required")
        if len(self.target) > 2048:
            raise ValidationInputError("target identifier is too long")


@dataclass(frozen=True, slots=True)
class Observation:
    """Sanitized facts from a collector; raw tokens, cookies and bodies are forbidden."""
    adapter: str
    context: AuthorizedContext
    facts: dict[str, Any]
    provenance: str
    observed_at: int

    def validate(self) -> None:
        self.context.validate()
        if not self.adapter or len(self.adapter) > 100:
            raise ValidationInputError("invalid adapter identity")
        if not self.provenance or len(self.provenance) > 500:
            raise ValidationInputError("evidence provenance is required")
        if type(self.observed_at) is not int or self.observed_at <= 0:
            raise ValidationInputError("invalid observation timestamp")
        encoded = json.dumps(self.facts, sort_keys=True, default=str).encode()
        if len(encoded) > 64_000:
            raise ValidationInputError("observation exceeds 64 KB")
        forbidden = {"authorization", "cookie", "set-cookie", "access_token",
                     "refresh_token", "id_token", "raw_body", "private_key",
                     "client_secret", "password", "session_token"}

        def inspect(value: Any) -> bool:
            if isinstance(value, dict):
                return any(
                    str(key).lower() in forbidden or inspect(child)
                    for key, child in value.items()
                )
            if isinstance(value, list):
                return any(inspect(child) for child in value)
            return False

        if inspect(self.facts):
            raise ValidationInputError("secret-bearing evidence fields are forbidden")


@dataclass(frozen=True, slots=True)
class ValidationEvidence:
    evidence_id: str
    technique: str
    technique_id: int
    project_id: str
    scope_id: str
    target_fingerprint: str
    adapter: str
    observed_at: int
    outcome: str
    confidence: float
    evidence_fingerprint: str
    provenance: str
    status: str = "potential"
    verifier: str | None = None


def _fingerprint(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode()
    return hashlib.sha256(raw).hexdigest()


def _bool(facts: dict[str, Any], key: str) -> bool:
    value = facts.get(key)
    if type(value) is not bool:
        raise ValidationInputError(f"'{key}' must be an explicit boolean observation")
    return value


class BaseAdapter:
    technique: ClassVar[str]
    required: ClassVar[tuple[str, ...]] = ()

    def evaluate(self, observation: Observation) -> ValidationEvidence:
        observation.validate()
        missing = [key for key in self.required if key not in observation.facts]
        if missing:
            raise ValidationInputError("missing observations: " + ", ".join(missing))
        outcome, confidence = self._assess(observation.facts)
        payload = {
            "technique": self.technique, "facts": observation.facts,
            "project": observation.context.project_id, "scope": observation.context.scope_id,
            "target": _fingerprint(observation.context.target),
            "adapter": observation.adapter, "timestamp": observation.observed_at,
        }
        return ValidationEvidence(
            evidence_id=_fingerprint(payload)[:24], technique=self.technique,
            technique_id=TECHNIQUES[self.technique],
            project_id=observation.context.project_id, scope_id=observation.context.scope_id,
            target_fingerprint=_fingerprint(observation.context.target),
            adapter=observation.adapter, observed_at=observation.observed_at,
            outcome=outcome, confidence=confidence, evidence_fingerprint=_fingerprint(payload),
            provenance=observation.provenance,
        )

    def _assess(self, facts: dict[str, Any]) -> tuple[str, float]:
        raise NotImplementedError



class SQLInjectionStagingAdapter(BaseAdapter):
    technique = "sqli"
    required = ("staging_harness", "control_result_fingerprint", "test_result_fingerprint", "database_error_class", "differential_reproduced", "canary_id")
    def _assess(self, f: dict[str, Any]) -> tuple[str, float]:
        if not _bool(f, "staging_harness"):
            raise ValidationInputError("SQL injection validation requires an isolated staging harness")
        for key in ("control_result_fingerprint", "test_result_fingerprint", "database_error_class", "canary_id"):
            if not isinstance(f[key], str) or not f[key] or len(f[key]) > 160:
                raise ValidationInputError("SQL staging evidence identifiers must be bounded strings")
        signal = (_bool(f, "differential_reproduced") and f["control_result_fingerprint"] != f["test_result_fingerprint"] and f["database_error_class"] not in {"none", "unknown"})
        return ("query_behavior_differential" if signal else "no_issue_observed", 0.75 if signal else 0.90)


class XSSStagingAdapter(BaseAdapter):
    technique = "xss"
    required = ("staging_harness", "canary_id", "rendered_canary_id", "html_encoded", "executable_context_observed", "sink_fingerprint")
    def _assess(self, f: dict[str, Any]) -> tuple[str, float]:
        if not _bool(f, "staging_harness"):
            raise ValidationInputError("XSS validation requires an isolated staging harness")
        for key in ("canary_id", "rendered_canary_id", "sink_fingerprint"):
            if not isinstance(f[key], str) or not f[key] or len(f[key]) > 160:
                raise ValidationInputError("XSS staging evidence identifiers must be bounded strings")
        signal = f["canary_id"] == f["rendered_canary_id"] and not _bool(f, "html_encoded") and _bool(f, "executable_context_observed")
        return ("unencoded_canary_in_executable_context" if signal else "no_issue_observed", 0.76 if signal else 0.91)


class SSRFStagingAdapter(BaseAdapter):
    technique = "ssrf"
    required = ("staging_harness", "callback_id", "callback_observed", "callback_source_verified", "controlled_callback_destination", "internal_destination_accessed")
    def _assess(self, f: dict[str, Any]) -> tuple[str, float]:
        if not _bool(f, "staging_harness"):
            raise ValidationInputError("SSRF validation requires a controlled staging harness")
        if not isinstance(f["callback_id"], str) or not f["callback_id"] or len(f["callback_id"]) > 160:
            raise ValidationInputError("SSRF callback identifier must be bounded")
        if _bool(f, "internal_destination_accessed"):
            raise ValidationInputError("internal destination access is forbidden in this adapter")
        signal = _bool(f, "callback_observed") and _bool(f, "callback_source_verified") and _bool(f, "controlled_callback_destination")
        return ("controlled_callback_received" if signal else "no_issue_observed", 0.78 if signal else 0.92)


class SSTIStagingAdapter(BaseAdapter):
    technique = "ssti"
    required = ("staging_harness", "canary_id", "literal_control_fingerprint", "rendered_output_fingerprint", "template_evaluation_observed")
    def _assess(self, f: dict[str, Any]) -> tuple[str, float]:
        if not _bool(f, "staging_harness"):
            raise ValidationInputError("SSTI validation requires an isolated staging harness")
        for key in ("canary_id", "literal_control_fingerprint", "rendered_output_fingerprint"):
            if not isinstance(f[key], str) or not f[key] or len(f[key]) > 160:
                raise ValidationInputError("SSTI staging evidence identifiers must be bounded strings")
        signal = _bool(f, "template_evaluation_observed") and f["literal_control_fingerprint"] != f["rendered_output_fingerprint"]
        return ("template_evaluation_differential" if signal else "no_issue_observed", 0.75 if signal else 0.91)


class CommandInjectionStagingAdapter(BaseAdapter):
    technique = "command_injection"
    required = ("staging_harness", "canary_id", "execution_canary_observed", "execution_audit_verified", "side_effects_detected")
    def _assess(self, f: dict[str, Any]) -> tuple[str, float]:
        if not _bool(f, "staging_harness"):
            raise ValidationInputError("command injection validation requires isolated staging")
        if not isinstance(f["canary_id"], str) or not f["canary_id"] or len(f["canary_id"]) > 160:
            raise ValidationInputError("command execution canary identifier must be bounded")
        if _bool(f, "side_effects_detected"):
            raise ValidationInputError("state-changing side effects invalidate command validation")
        signal = _bool(f, "execution_canary_observed") and _bool(f, "execution_audit_verified")
        return ("execution_canary_confirmed_by_harness" if signal else "no_issue_observed", 0.77 if signal else 0.93)

class JWTValidationAdapter(BaseAdapter):
    technique = "jwt"
    required = ("signature_valid", "issuer_valid", "audience_valid",
                "algorithm_allowed", "key_source_trusted", "expiry_valid")

    def _assess(self, f: dict[str, Any]) -> tuple[str, float]:
        checks = [_bool(f, k) for k in self.required]
        return ("policy_violation" if not all(checks) else "no_issue_observed",
                0.98 if not all(checks) else 0.95)


class OAuthMisconfigurationAdapter(BaseAdapter):
    technique = "oauth"
    required = ("state_bound", "pkce_s256_enforced", "redirect_uri_exact",
                "issuer_bound", "nonce_valid", "token_audience_valid")

    def _assess(self, f: dict[str, Any]) -> tuple[str, float]:
        checks = [_bool(f, k) for k in self.required]
        return ("policy_violation" if not all(checks) else "no_issue_observed",
                0.97 if not all(checks) else 0.94)


class PrivilegeEscalationAdapter(BaseAdapter):
    technique = "privilege_escalation"
    required = ("principal_role", "resource_required_role", "observed_access",
                "control_access", "identity_pair_verified")

    def _assess(self, f: dict[str, Any]) -> tuple[str, float]:
        if not all(isinstance(f[k], str) and f[k] for k in self.required[:2]):
            raise ValidationInputError("role names must be non-empty strings")
        observed, control, paired = (_bool(f, k) for k in self.required[2:])
        violation = observed and not control and paired
        return ("policy_violation" if violation else "inconclusive" if observed else "no_issue_observed",
                0.99 if violation else 0.55 if observed else 0.92)


class RequestSmugglingAdapter(BaseAdapter):
    technique = "request_smuggling"
    required = ("frontend_parse_fingerprint", "backend_parse_fingerprint",
                "baseline_frontend_fingerprint", "baseline_backend_fingerprint",
                "staging_harness", "connection_reuse_observed")

    def _assess(self, f: dict[str, Any]) -> tuple[str, float]:
        if not _bool(f, "staging_harness"):
            raise ValidationInputError("request parser differential checks require a controlled staging harness")
        # No ambiguous raw HTTP requests are generated by this adapter. It compares
        # parser telemetry already captured by a purpose-built test harness.
        divergent = f["frontend_parse_fingerprint"] != f["backend_parse_fingerprint"]
        baseline_changed = (f["frontend_parse_fingerprint"] != f["baseline_frontend_fingerprint"]
                            or f["backend_parse_fingerprint"] != f["baseline_backend_fingerprint"])
        confirmed_signal = divergent and baseline_changed and _bool(f, "connection_reuse_observed")
        return ("parser_differential" if confirmed_signal else "no_issue_observed",
                0.96 if confirmed_signal else 0.90)


class CachePoisoningAdapter(BaseAdapter):
    technique = "cache_poisoning"
    required = ("cache_key_fingerprint", "response_fingerprint",
                "control_cache_key_fingerprint", "control_response_fingerprint",
                "unkeyed_input_changed", "staging_harness")

    def _assess(self, f: dict[str, Any]) -> tuple[str, float]:
        if not _bool(f, "staging_harness"):
            raise ValidationInputError("cache differential checks require staging")
        differential = (f["cache_key_fingerprint"] == f["control_cache_key_fingerprint"]
                        and f["response_fingerprint"] != f["control_response_fingerprint"]
                        and _bool(f, "unkeyed_input_changed"))
        return ("cache_key_response_mismatch" if differential else "no_issue_observed",
                0.96 if differential else 0.90)


class CacheDeceptionAdapter(BaseAdapter):
    technique = "cache_deception"
    required = ("personalized_response", "cacheable_response",
                "static_suffix_route", "cache_key_fingerprint",
                "control_cache_key_fingerprint", "staging_harness")

    def _assess(self, f: dict[str, Any]) -> tuple[str, float]:
        if not _bool(f, "staging_harness"):
            raise ValidationInputError("cache deception checks require staging")
        issue = (_bool(f, "personalized_response") and _bool(f, "cacheable_response")
                 and _bool(f, "static_suffix_route")
                 and f["cache_key_fingerprint"] == f["control_cache_key_fingerprint"])
        return ("personalized_content_cacheable" if issue else "no_issue_observed",
                0.96 if issue else 0.91)


class SubdomainTakeoverAdapter(BaseAdapter):
    technique = "subdomain_takeover"
    required = ("cname_target", "provider_fingerprint", "provider_resource_present",
                "ownership_proof", "dns_observation_source")

    def _assess(self, f: dict[str, Any]) -> tuple[str, float]:
        if not isinstance(f["cname_target"], str) or not isinstance(f["provider_fingerprint"], str):
            raise ValidationInputError("DNS and provider fingerprints must be strings")
        absent = not _bool(f, "provider_resource_present")
        owned = _bool(f, "ownership_proof")
        # A dangling CNAME alone is never enough to claim takeover.
        return ("potential_dangling_service" if absent and owned else "inconclusive",
                0.85 if absent and owned else 0.45)


class DNSRebindingAdapter(BaseAdapter):
    technique = "dns_rebinding"
    required = ("initial_answer_fingerprint", "later_answer_fingerprint",
                "initial_address_class", "later_address_class", "resolver_observation",
                "controlled_domain")

    def _assess(self, f: dict[str, Any]) -> tuple[str, float]:
        if not _bool(f, "controlled_domain"):
            raise ValidationInputError("DNS rebinding observations require a controlled domain")
        changed = f["initial_answer_fingerprint"] != f["later_answer_fingerprint"]
        class_changed = f["initial_address_class"] != f["later_address_class"]
        # Resolver observations are passive fixture data; no lookups are initiated.
        signal = changed and class_changed
        return ("address_class_transition" if signal else "no_issue_observed",
                0.94 if signal else 0.88)


class RaceConditionAdapter(BaseAdapter):
    technique = "race_condition"
    required = ("staging_harness", "operation_id", "expected_invariant",
                "observed_invariant", "concurrency_level", "runs",
                "control_runs", "duplicate_effects")

    def _assess(self, f: dict[str, Any]) -> tuple[str, float]:
        if not _bool(f, "staging_harness"):
            raise ValidationInputError("race checks require an isolated staging harness")
        for key in ("concurrency_level", "runs", "control_runs", "duplicate_effects"):
            if type(f[key]) is not int or not 1 <= f[key] <= 1000:
                raise ValidationInputError(f"'{key}' must be an integer from 1 to 1000")
        if f["runs"] < 2 or f["control_runs"] < 1:
            raise ValidationInputError("repeated and control runs are required")
        violation = (f["expected_invariant"] != f["observed_invariant"]
                     and f["duplicate_effects"] > 0)
        return ("invariant_violation" if violation else "no_issue_observed",
                0.97 if violation else 0.90)


class BusinessLogicAdapter(BaseAdapter):
    technique = "business_logic"
    required = ("workflow_name", "expected_transition", "observed_transition",
                "control_transition", "test_identity", "staging_harness")

    def _assess(self, f: dict[str, Any]) -> tuple[str, float]:
        if not _bool(f, "staging_harness"):
            raise ValidationInputError("business workflow checks require staging")
        if not all(isinstance(f[k], str) and f[k] for k in
                   ("workflow_name", "expected_transition", "observed_transition", "control_transition", "test_identity")):
            raise ValidationInputError("workflow and identity labels must be non-empty strings")
        violation = (f["observed_transition"] != f["expected_transition"]
                     and f["control_transition"] == f["expected_transition"])
        return ("workflow_invariant_violation" if violation else "no_issue_observed",
                0.96 if violation else 0.90)


class InformationDisclosureAdapter(BaseAdapter):
    technique = "information_disclosure"
    required = ("exposed_metadata_names", "known_secret_canary_detected",
                "response_fingerprint", "baseline_fingerprint")

    def _assess(self, f: dict[str, Any]) -> tuple[str, float]:
        names = f["exposed_metadata_names"]
        if not isinstance(names, list) or len(names) > 100:
            raise ValidationInputError("metadata names must be a bounded list")
        if any(not isinstance(x, str) or len(x) > 100 for x in names):
            raise ValidationInputError("metadata names must be short strings")
        signal = bool(names) or _bool(f, "known_secret_canary_detected")
        return ("sensitive_metadata_exposed" if signal else "no_issue_observed",
                0.94 if signal else 0.90)


ADAPTERS: dict[str, BaseAdapter] = {
    cls.technique: cls() for cls in (
        SQLInjectionStagingAdapter, XSSStagingAdapter, SSRFStagingAdapter,
        SSTIStagingAdapter, CommandInjectionStagingAdapter,
        JWTValidationAdapter, OAuthMisconfigurationAdapter, PrivilegeEscalationAdapter,
        RequestSmugglingAdapter, CachePoisoningAdapter, CacheDeceptionAdapter,
        SubdomainTakeoverAdapter, DNSRebindingAdapter, RaceConditionAdapter,
        BusinessLogicAdapter, InformationDisclosureAdapter,
    )
}


def independently_verify(
    primary: ValidationEvidence,
    verification: Observation,
    *,
    verifier_id: str = "independent-invariant-verifier",
) -> ValidationEvidence:
    """Re-run a technique-specific invariant using a separate observation.

    Verification must be separately collected, have a distinct adapter identity,
    and match the same project/scope/target. The verifier never trusts primary facts.
    """
    verification.validate()
    if verification.adapter == primary.adapter:
        raise ValidationInputError("independent verification requires a distinct adapter")
    if verification.provenance == primary.provenance:
        raise ValidationInputError("independent verification requires a distinct provenance source")
    if (verification.context.project_id != primary.project_id
            or verification.context.scope_id != primary.scope_id
            or _fingerprint(verification.context.target) != primary.target_fingerprint):
        raise ValidationInputError("verification observation is not bound to the original scope")
    adapter = ADAPTERS.get(primary.technique)
    if adapter is None:
        raise ValidationInputError("no independent verifier exists for this technique")
    second = adapter.evaluate(verification)
    reproducible = (second.outcome == primary.outcome
                    and second.evidence_fingerprint != primary.evidence_fingerprint
                    and second.outcome not in {"no_issue_observed", "inconclusive"})
    status = "confirmed" if reproducible else "potential"
    combined = _fingerprint({
        "primary": primary.evidence_fingerprint,
        "verification": second.evidence_fingerprint,
        "verifier": verifier_id, "status": status,
    })
    return ValidationEvidence(
        evidence_id=combined[:24], technique=primary.technique,
        technique_id=primary.technique_id, project_id=primary.project_id,
        scope_id=primary.scope_id, target_fingerprint=primary.target_fingerprint,
        adapter=primary.adapter, observed_at=second.observed_at,
        outcome=primary.outcome, confidence=min(primary.confidence, second.confidence),
        evidence_fingerprint=combined, provenance=primary.provenance + " | independently verified",
        status=status, verifier=verifier_id,
    )
