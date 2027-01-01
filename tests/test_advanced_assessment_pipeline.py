from __future__ import annotations

import time

import pytest

from zyron_api.security_testing.advanced_validators import (
    ADAPTERS, TECHNIQUES, AuthorizedContext, Observation, ValidationInputError,
    independently_verify,
)


def observation(adapter: str, facts: dict[str, object], provenance: str) -> Observation:
    return Observation(
        adapter=adapter,
        context=AuthorizedContext(
            project_id="project-1", scope_id="scope-staging-1",
            target="https://staging.example.test", authorized=True, staging=True,
        ),
        facts=facts, provenance=provenance, observed_at=int(time.time()),
    )


def test_all_sixteen_advanced_adapters_are_registered():
    assert len(ADAPTERS) == 16
    assert {TECHNIQUES[item.technique] for item in ADAPTERS.values()} == {
        1, 2, 4, 5, 11, 14, 21, 22, 34, 35, 36, 37, 38, 39, 40, 41
    }


def test_jwt_adapter_and_independent_verifier_reproduce_same_invariant():
    facts = {
        "signature_valid": False, "issuer_valid": True, "audience_valid": True,
        "algorithm_allowed": True, "key_source_trusted": True, "expiry_valid": True,
    }
    primary = ADAPTERS["jwt"].evaluate(observation("collector-jwks", facts, "staging-jwks-fixture"))
    verified = independently_verify(
        primary, observation("independent-jwt-fixture", facts, "separate-jwks-fixture"),
    )
    assert primary.outcome == "policy_violation"
    assert verified.status == "confirmed"
    assert verified.verifier == "independent-invariant-verifier"


def test_verification_rejects_same_adapter_or_same_provenance():
    facts = {
        "signature_valid": False, "issuer_valid": True, "audience_valid": True,
        "algorithm_allowed": True, "key_source_trusted": True, "expiry_valid": True,
    }
    primary = ADAPTERS["jwt"].evaluate(observation("collector-a", facts, "same"))
    with pytest.raises(ValidationInputError, match="distinct adapter"):
        independently_verify(primary, observation("collector-a", facts, "different"))
    with pytest.raises(ValidationInputError, match="distinct provenance"):
        independently_verify(primary, observation("collector-b", facts, "same"))


def test_observation_rejects_secret_fields_and_unauthorized_scope():
    obs = observation("collector", {"authorization": "Bearer synthetic"}, "fixture")
    with pytest.raises(ValidationInputError, match="secret-bearing"):
        obs.validate()
    unauthorized = Observation(
        adapter="collector",
        context=AuthorizedContext(
            project_id="p", scope_id="s", target="https://staging.example.test",
            authorized=False, staging=True,
        ),
        facts={}, provenance="fixture", observed_at=int(time.time()),
    )
    with pytest.raises(ValidationInputError, match="authorization"):
        unauthorized.validate()


def test_observation_rejects_oversized_payload():
    obs = observation("collector", {"metadata": "x" * 65_000}, "fixture")
    with pytest.raises(ValidationInputError, match="64 KB"):
        obs.validate()


def test_technique_specific_staging_guards_are_enforced():
    facts = {
        "staging_harness": False,
        "frontend_parse_fingerprint": "front-a",
        "backend_parse_fingerprint": "back-b",
        "baseline_frontend_fingerprint": "front-a",
        "baseline_backend_fingerprint": "back-a",
        "connection_reuse_observed": True,
    }
    with pytest.raises(ValidationInputError, match="controlled staging"):
        ADAPTERS["request_smuggling"].evaluate(
            observation("parser-fixture", facts, "controlled-fixture")
        )


def test_advanced_router_exposes_owner_scoped_observation_contract():
    from zyron_api.scans.advanced_router import router

    paths = {route.path for route in router.routes}
    assert "/api/v1/scans/{scan_id}/advanced-observations" in paths



def test_nested_secret_fields_are_rejected():
    obs = observation("collector", {"metadata": {"headers": {"authorization": "synthetic"}}}, "fixture")
    with pytest.raises(ValidationInputError, match="secret-bearing"):
        obs.validate()


def test_non_staging_context_is_rejected():
    obs = Observation(
        adapter="collector",
        context=AuthorizedContext(
            project_id="p", scope_id="s", target="https://staging.example.test",
            authorized=True, staging=False,
        ),
        facts={}, provenance="fixture", observed_at=int(time.time()),
    )
    with pytest.raises(ValidationInputError, match="staging authorization"):
        obs.validate()


@pytest.mark.parametrize(
    ("technique", "facts"),
    [
        ("sqli", {
            "staging_harness": True, "control_result_fingerprint": "control-a",
            "test_result_fingerprint": "test-b", "database_error_class": "constraint",
            "differential_reproduced": True, "canary_id": "sql-canary-01",
        }),
        ("xss", {
            "staging_harness": True, "canary_id": "xss-canary-01",
            "rendered_canary_id": "xss-canary-01", "html_encoded": False,
            "executable_context_observed": True, "sink_fingerprint": "sink-a",
        }),
        ("ssrf", {
            "staging_harness": True, "callback_id": "callback-01",
            "callback_observed": True, "callback_source_verified": True,
            "controlled_callback_destination": True, "internal_destination_accessed": False,
        }),
        ("ssti", {
            "staging_harness": True, "canary_id": "ssti-canary-01",
            "literal_control_fingerprint": "literal-a", "rendered_output_fingerprint": "render-b",
            "template_evaluation_observed": True,
        }),
        ("command_injection", {
            "staging_harness": True, "canary_id": "cmd-canary-01",
            "execution_canary_observed": True, "execution_audit_verified": True,
            "side_effects_detected": False,
        }),
    ],
)
def test_core_injection_staging_adapters_require_reproducible_harness_evidence(technique, facts):
    primary = ADAPTERS[technique].evaluate(observation("collector-primary", facts, "primary-fixture"))
    second = independently_verify(
        primary, observation("collector-independent", dict(facts), "independent-fixture"),
    )
    assert primary.outcome != "no_issue_observed"
    assert second.status == "confirmed"
    assert second.verifier == "independent-invariant-verifier"


@pytest.mark.parametrize("technique", ["sqli", "xss", "ssrf", "ssti", "command_injection"])
def test_core_injection_staging_adapters_reject_non_staging_observations(technique):
    adapter = ADAPTERS[technique]
    facts = {key: False for key in adapter.required}
    with pytest.raises(ValidationInputError, match="staging"):
        adapter.evaluate(observation("collector", facts, "fixture"))


@pytest.mark.parametrize(
    ("technique", "facts"),
    [
        ("sqli", {
            "staging_harness": True, "control_result_fingerprint": "same",
            "test_result_fingerprint": "same", "database_error_class": "none",
            "differential_reproduced": False, "canary_id": "sql-safe-01",
        }),
        ("xss", {
            "staging_harness": True, "canary_id": "xss-safe-01",
            "rendered_canary_id": "xss-safe-01", "html_encoded": True,
            "executable_context_observed": False, "sink_fingerprint": "sink-safe",
        }),
        ("ssrf", {
            "staging_harness": True, "callback_id": "callback-safe-01",
            "callback_observed": False, "callback_source_verified": False,
            "controlled_callback_destination": True, "internal_destination_accessed": False,
        }),
        ("ssti", {
            "staging_harness": True, "canary_id": "ssti-safe-01",
            "literal_control_fingerprint": "same", "rendered_output_fingerprint": "same",
            "template_evaluation_observed": False,
        }),
        ("command_injection", {
            "staging_harness": True, "canary_id": "cmd-safe-01",
            "execution_canary_observed": False, "execution_audit_verified": False,
            "side_effects_detected": False,
        }),
    ],
)
def test_core_injection_staging_adapters_pass_secure_control_fixtures(technique, facts):
    result = ADAPTERS[technique].evaluate(
        observation("secure-control-fixture", facts, "secure-fixture-run"),
    )
    assert result.outcome == "no_issue_observed"
