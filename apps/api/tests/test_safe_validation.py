from __future__ import annotations

import hashlib

import pytest

from zyron_api.scans.safe_validation import (
    response_fingerprint,
    validate_authentication_boundary,
    validate_business_invariant,
    validate_idor_observations,
    validate_safe_poc,
)

OWNER_HASH = hashlib.sha256(b"owner resource representation").hexdigest()
OTHER_HASH = hashlib.sha256(b"different representation").hexdigest()
STATE_A = hashlib.sha256(b"before").hexdigest()
STATE_B = hashlib.sha256(b"after").hexdigest()


def test_idor_requires_two_authenticated_distinct_principals_and_owner_assertion():
    result = validate_idor_observations(
        resource_key="order-123", owner_principal="user-a",
        requester_principal="user-b", owner_authenticated=True,
        requester_authenticated=True, owner_status=200, requester_status=200,
        owner_body_sha256=OWNER_HASH, requester_body_sha256=OWNER_HASH,
        expected_owner="user-a",
    )
    assert result.status == "confirmed"
    assert result.category == "idor"
    assert result.evidence["raw_response_bodies_stored"] is False


def test_idor_does_not_confirm_when_resource_equivalence_is_unproven():
    result = validate_idor_observations(
        resource_key="order-123", owner_principal="user-a",
        requester_principal="user-b", owner_authenticated=True,
        requester_authenticated=True, owner_status=200, requester_status=200,
        owner_body_sha256=OWNER_HASH, requester_body_sha256=OTHER_HASH,
        expected_owner="user-a",
    )
    assert result.status == "potential"


def test_idor_reports_denied_cross_principal_access_as_not_observed():
    result = validate_idor_observations(
        resource_key="order-123", owner_principal="user-a",
        requester_principal="user-b", owner_authenticated=True,
        requester_authenticated=True, owner_status=200, requester_status=403,
        owner_body_sha256=OWNER_HASH, requester_body_sha256=None,
        expected_owner="user-a",
    )
    assert result.status == "not_observed"


def test_idor_requires_distinct_authenticated_sessions():
    result = validate_idor_observations(
        resource_key="order-123", owner_principal="user-a",
        requester_principal="user-a", owner_authenticated=True,
        requester_authenticated=True, owner_status=200, requester_status=200,
        owner_body_sha256=OWNER_HASH, requester_body_sha256=OWNER_HASH,
        expected_owner="user-a",
    )
    assert result.status == "inconclusive"


def test_authentication_boundary_needs_confirmed_authenticated_control():
    result = validate_authentication_boundary(
        endpoint="https://staging.example.test/account",
        anonymous_status=401, authenticated_status=200,
        authenticated_context_confirmed=True, expected_protected=True,
    )
    assert result.status == "not_observed"


def test_anonymous_success_is_only_potential_authentication_signal():
    result = validate_authentication_boundary(
        endpoint="https://staging.example.test/account",
        anonymous_status=200, authenticated_status=None,
        authenticated_context_confirmed=False, expected_protected=True,
    )
    assert result.status == "potential"


def test_business_logic_stateful_check_requires_explicit_approval():
    result = validate_business_invariant(
        invariant_id="checkout-total", expected_outcome="rejected",
        observed_outcome="accepted", state_before_sha256=STATE_A,
        state_after_sha256=STATE_B, operation_was_explicitly_approved=False,
    )
    assert result.status == "inconclusive"
    assert "stateful_operation_requires_explicit_approval" in result.reasons


def test_business_logic_mismatch_is_review_signal_not_confirmation():
    result = validate_business_invariant(
        invariant_id="checkout-total", expected_outcome="rejected",
        observed_outcome="accepted", state_before_sha256=STATE_A,
        state_after_sha256=STATE_B, operation_was_explicitly_approved=True,
    )
    assert result.status == "potential"


def test_safe_poc_needs_repeated_independent_observations_and_scope_gate():
    observations = [{"status": 200, "marker": "stable"}, {"status": 200, "marker": "stable"}]
    result = validate_safe_poc(
        check_id="reflected-marker", observations=observations,
        independent_runs=2, side_effects_detected=False, scope_revalidated=True,
    )
    assert result.status == "potential"
    assert result.confidence <= 0.69


def test_safe_poc_fails_closed_on_side_effects_or_scope_failure():
    result = validate_safe_poc(
        check_id="marker", observations=[{"status": 200, "marker": "x"}] * 2,
        independent_runs=2, side_effects_detected=True, scope_revalidated=True,
    )
    assert result.status == "inconclusive"


def test_safe_poc_rejects_non_reproducible_observations():
    result = validate_safe_poc(
        check_id="marker", observations=[
            {"status": 200, "marker": "x"}, {"status": 404, "marker": None},
        ], independent_runs=2, side_effects_detected=False, scope_revalidated=True,
    )
    assert result.status == "inconclusive"


def test_response_fingerprint_does_not_return_body():
    assert response_fingerprint(b"private response") == hashlib.sha256(b"private response").hexdigest()
    with pytest.raises(ValueError):
        response_fingerprint(b"x" * 1_000_001)


def test_invalid_fingerprint_is_rejected():
    with pytest.raises(ValueError, match="SHA-256"):
        validate_idor_observations(
            resource_key="item-1", owner_principal="a", requester_principal="b",
            owner_authenticated=True, requester_authenticated=True,
            owner_status=200, requester_status=200,
            owner_body_sha256="bad", requester_body_sha256=OWNER_HASH,
            expected_owner="a",
        )
