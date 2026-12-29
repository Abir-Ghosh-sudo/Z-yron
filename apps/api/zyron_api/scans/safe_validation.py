"""Conservative validators for explicitly authorized security-test observations.

These functions do not send traffic or execute exploit payloads. They evaluate
bounded metadata collected by an approved adapter and deliberately distinguish
signals from confirmed vulnerabilities. Active adapters must enforce scope before
every request and supply independently observed principal identities.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import urlsplit

_SAFE_ID = re.compile(r"^[A-Za-z0-9_.:@-]{1,160}$")
_SHA256 = re.compile(r"^[a-f0-9]{64}$")


@dataclass(frozen=True, slots=True)
class ValidationResult:
    check_id: str
    category: str
    status: Literal["potential", "confirmed", "inconclusive", "not_observed"]
    confidence: float
    reasons: tuple[str, ...]
    evidence: dict[str, Any]


def _result(
    check_id: str,
    category: str,
    status: Literal["potential", "confirmed", "inconclusive", "not_observed"],
    confidence: float,
    reasons: list[str],
    evidence: dict[str, Any],
) -> ValidationResult:
    return ValidationResult(
        check_id=check_id,
        category=category,
        status=status,
        confidence=max(0.0, min(0.99, round(confidence, 4))),
        reasons=tuple(sorted(set(reasons))),
        evidence=evidence,
    )


def validate_idor_observations(
    *,
    resource_key: str,
    owner_principal: str,
    requester_principal: str,
    owner_authenticated: bool,
    requester_authenticated: bool,
    owner_status: int,
    requester_status: int,
    owner_body_sha256: str | None,
    requester_body_sha256: str | None,
    expected_owner: str,
) -> ValidationResult:
    """Evaluate a paired, same-resource access-control observation.

    A 2xx response to a non-owner is only a potential signal. Confirmation also
    requires an independently supplied ownership assertion and matching resource
    fingerprints from two authenticated, distinct principals.
    """
    if not _SAFE_ID.fullmatch(resource_key) or not all(
        _SAFE_ID.fullmatch(value)
        for value in (owner_principal, requester_principal, expected_owner)
    ):
        raise ValueError("Principal and resource identifiers must be bounded safe IDs")
    if any(type(code) is not int or not 100 <= code <= 599
           for code in (owner_status, requester_status)):
        raise ValueError("HTTP status codes must be between 100 and 599")
    for digest in (owner_body_sha256, requester_body_sha256):
        if digest is not None and not _SHA256.fullmatch(digest):
            raise ValueError("Response fingerprints must be lowercase SHA-256 digests")

    evidence = {
        "resource_key": resource_key,
        "owner_principal": owner_principal,
        "requester_principal": requester_principal,
        "owner_status": owner_status,
        "requester_status": requester_status,
        "response_fingerprints_match": bool(
            owner_body_sha256 and requester_body_sha256
            and owner_body_sha256 == requester_body_sha256
        ),
        "raw_response_bodies_stored": False,
    }
    if not owner_authenticated or not requester_authenticated:
        return _result("ZY-AC-IDOR-PAIR-001", "idor", "inconclusive", 0.0,
                       ["both_principals_must_be_authenticated"], evidence)
    if owner_principal == requester_principal:
        return _result("ZY-AC-IDOR-PAIR-001", "idor", "inconclusive", 0.0,
                       ["distinct_principals_required"], evidence)
    if owner_principal != expected_owner:
        return _result("ZY-AC-IDOR-PAIR-001", "idor", "inconclusive", 0.0,
                       ["ownership_assertion_does_not_match_owner_session"], evidence)
    if not 200 <= owner_status < 300:
        return _result("ZY-AC-IDOR-PAIR-001", "idor", "inconclusive", 0.0,
                       ["owner_baseline_not_successful"], evidence)
    if requester_status in {401, 403, 404}:
        return _result("ZY-AC-IDOR-PAIR-001", "idor", "not_observed", 0.95,
                       ["non_owner_access_denied"], evidence)
    if not 200 <= requester_status < 300:
        return _result("ZY-AC-IDOR-PAIR-001", "idor", "inconclusive", 0.2,
                       ["non_owner_response_not_interpretable"], evidence)
    if not evidence["response_fingerprints_match"]:
        return _result("ZY-AC-IDOR-PAIR-001", "idor", "potential", 0.45,
                       ["non_owner_received_success_response", "resource_equivalence_unproven"],
                       evidence)
    return _result("ZY-AC-IDOR-PAIR-001", "idor", "potential", 0.69,
                   ["distinct_authenticated_principals", "same_resource_fingerprint",
                    "non_owner_received_success_response",
                    "fingerprint_equality_is_not_proof_of_sensitive_data_equivalence",
                    "independent_authorization_oracle_required"],
                   evidence)


def validate_authentication_boundary(
    *,
    endpoint: str,
    anonymous_status: int,
    authenticated_status: int | None,
    authenticated_context_confirmed: bool,
    expected_protected: bool,
) -> ValidationResult:
    """Compare anonymous and authenticated status metadata for a protected route."""
    parsed = urlsplit(endpoint)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.username:
        raise ValueError("A valid HTTP(S) endpoint is required")
    if type(anonymous_status) is not int or not 100 <= anonymous_status <= 599:
        raise ValueError("Invalid anonymous status")
    if authenticated_status is not None and (
        type(authenticated_status) is not int or not 100 <= authenticated_status <= 599
    ):
        raise ValueError("Invalid authenticated status")
    evidence = {
        "endpoint": f"{parsed.scheme}://{parsed.netloc}{parsed.path}"[:2048],
        "anonymous_status": anonymous_status,
        "authenticated_status": authenticated_status,
        "authenticated_context_confirmed": authenticated_context_confirmed,
    }
    if not expected_protected:
        return _result("ZY-AUTH-BOUNDARY-001", "authentication", "inconclusive", 0.0,
                       ["route_protection_expectation_not_supplied"], evidence)
    if 200 <= anonymous_status < 300:
        return _result("ZY-AUTH-BOUNDARY-001", "authentication", "potential", 0.55,
                       ["anonymous_request_received_success_response",
                        "response_content_authorization_not_verified"], evidence)
    if anonymous_status not in {401, 403, 404}:
        return _result("ZY-AUTH-BOUNDARY-001", "authentication", "inconclusive", 0.2,
                       ["anonymous_response_not_interpretable"], evidence)
    if authenticated_status is None or not authenticated_context_confirmed:
        return _result("ZY-AUTH-BOUNDARY-001", "authentication", "inconclusive", 0.0,
                       ["authenticated_control_observation_missing"], evidence)
    if 200 <= authenticated_status < 300:
        return _result("ZY-AUTH-BOUNDARY-001", "authentication", "not_observed", 0.95,
                       ["anonymous_denied_authenticated_session_allowed"], evidence)
    return _result("ZY-AUTH-BOUNDARY-001", "authentication", "potential", 0.4,
                   ["authenticated_control_did_not_reach_protected_route"], evidence)


def validate_business_invariant(
    *,
    invariant_id: str,
    expected_outcome: str,
    observed_outcome: str,
    state_before_sha256: str,
    state_after_sha256: str,
    operation_was_explicitly_approved: bool,
) -> ValidationResult:
    """Compare externally supplied business-rule expectations and state hashes."""
    if not _SAFE_ID.fullmatch(invariant_id):
        raise ValueError("Invariant identifier is invalid")
    if not expected_outcome or len(expected_outcome) > 256 or not observed_outcome or len(observed_outcome) > 256:
        raise ValueError("Business invariant outcomes must be bounded and non-empty")
    if not _SHA256.fullmatch(state_before_sha256) or not _SHA256.fullmatch(state_after_sha256):
        raise ValueError("State fingerprints must be lowercase SHA-256 digests")
    evidence = {
        "invariant_id": invariant_id,
        "expected_outcome": expected_outcome,
        "observed_outcome": observed_outcome,
        "state_changed": state_before_sha256 != state_after_sha256,
        "state_values_stored": False,
    }
    if not operation_was_explicitly_approved:
        return _result("ZY-BIZ-INVARIANT-001", "business_logic", "inconclusive", 0.0,
                       ["stateful_operation_requires_explicit_approval"], evidence)
    if expected_outcome == observed_outcome:
        return _result("ZY-BIZ-INVARIANT-001", "business_logic", "not_observed", 0.95,
                       ["business_invariant_satisfied"], evidence)
    return _result("ZY-BIZ-INVARIANT-001", "business_logic", "potential", 0.55,
                   ["business_invariant_mismatch", "manual_review_required"], evidence)


def validate_safe_poc(
    *,
    check_id: str,
    observations: list[dict[str, Any]],
    independent_runs: int,
    side_effects_detected: bool,
    scope_revalidated: bool,
) -> ValidationResult:
    """Require repeatable, scope-revalidated evidence before a safe PoC is confirmed."""
    if not _SAFE_ID.fullmatch(check_id):
        raise ValueError("Check identifier is invalid")
    if not 0 <= independent_runs <= 10 or len(observations) > 20:
        raise ValueError("PoC observation count exceeds configured bounds")
    bounded = []
    for item in observations:
        if not isinstance(item, dict):
            raise ValueError("PoC observations must be objects")
        status = item.get("status")
        marker = item.get("marker")
        if type(status) is not int or not 100 <= status <= 599:
            raise ValueError("PoC observation has an invalid status")
        if marker is not None and (not isinstance(marker, str) or len(marker) > 128):
            raise ValueError("PoC marker is invalid")
        bounded.append({"status": status, "marker_present": bool(marker)})
    evidence = {
        "observation_count": len(bounded),
        "independent_runs": independent_runs,
        "side_effects_detected": side_effects_detected,
        "scope_revalidated": scope_revalidated,
        "raw_payloads_stored": False,
    }
    if side_effects_detected or not scope_revalidated:
        return _result("ZY-SAFE-POC-001", "poc_validation", "inconclusive", 0.0,
                       ["side_effect_or_scope_gate_failed"], evidence)
    if independent_runs < 2 or len(bounded) < 2:
        return _result("ZY-SAFE-POC-001", "poc_validation", "potential", 0.35,
                       ["independent_reproduction_insufficient"], evidence)
    signatures = {(item["status"], item["marker_present"]) for item in bounded}
    if len(signatures) != 1:
        return _result("ZY-SAFE-POC-001", "poc_validation", "inconclusive", 0.25,
                       ["observations_not_reproducible"], evidence)
    if not bounded[0]["marker_present"]:
        return _result("ZY-SAFE-POC-001", "poc_validation", "not_observed", 0.9,
                       ["validation_marker_not_observed"], evidence)
    return _result("ZY-SAFE-POC-001", "poc_validation", "potential", 0.69,
                   ["repeatable_marker_signal", "independent_security_review_required"],
                   evidence)


def response_fingerprint(body: bytes) -> str:
    """Hash a bounded response body without retaining or returning its contents."""
    if not isinstance(body, bytes) or len(body) > 1_000_000:
        raise ValueError("Response body must be bytes no larger than 1 MB")
    return hashlib.sha256(body).hexdigest()
