from __future__ import annotations

import pytest

from zyron_api.security_testing.advanced_validators import (
    ADAPTERS, AuthorizedContext, Observation, ValidationInputError,
    independently_verify,
)


@pytest.fixture
def context() -> AuthorizedContext:
    return AuthorizedContext("project-1", "scope-1", "https://staging.example.test", True, True)


def observe(context, adapter: str, facts: dict, timestamp: int = 1_800_000_000) -> Observation:
    return Observation(adapter, context, facts, "controlled-staging-fixture", timestamp)


def test_every_requested_technique_has_a_dedicated_adapter():
    expected = {
        "jwt", "oauth", "privilege_escalation", "request_smuggling",
        "cache_poisoning", "cache_deception", "subdomain_takeover",
        "dns_rebinding", "race_condition", "business_logic",
        "information_disclosure",
    }
    assert expected <= ADAPTERS.keys()
    assert len({type(adapter) for adapter in ADAPTERS.values()}) == len(expected)


def test_jwt_requires_all_independent_policy_observations(context):
    facts = {
        "signature_valid": True, "issuer_valid": True, "audience_valid": True,
        "algorithm_allowed": True, "key_source_trusted": True, "expiry_valid": False,
    }
    result = ADAPTERS["jwt"].evaluate(observe(context, "jwt-primary", facts))
    assert result.outcome == "policy_violation"
    assert result.status == "potential"
    assert result.technique_id == 21


def test_oauth_adapter_detects_missing_pkce(context):
    facts = {
        "state_bound": True, "pkce_s256_enforced": False, "redirect_uri_exact": True,
        "issuer_bound": True, "nonce_valid": True, "token_audience_valid": True,
    }
    assert ADAPTERS["oauth"].evaluate(observe(context, "oauth-a", facts)).outcome == "policy_violation"


def test_request_smuggling_fails_closed_without_staging(context):
    facts = {
        "frontend_parse_fingerprint": "a", "backend_parse_fingerprint": "b",
        "baseline_frontend_fingerprint": "a", "baseline_backend_fingerprint": "a",
        "staging_harness": False, "connection_reuse_observed": True,
    }
    with pytest.raises(ValidationInputError):
        ADAPTERS["request_smuggling"].evaluate(observe(context, "proxy-a", facts))


def test_cache_poisoning_requires_key_collision_and_response_difference(context):
    facts = {
        "cache_key_fingerprint": "same", "response_fingerprint": "changed",
        "control_cache_key_fingerprint": "same", "control_response_fingerprint": "baseline",
        "unkeyed_input_changed": True, "staging_harness": True,
    }
    result = ADAPTERS["cache_poisoning"].evaluate(observe(context, "cache-a", facts))
    assert result.outcome == "cache_key_response_mismatch"


def test_subdomain_cname_alone_is_inconclusive(context):
    facts = {
        "cname_target": "orphan.provider.test", "provider_fingerprint": "provider-x",
        "provider_resource_present": False, "ownership_proof": False,
        "dns_observation_source": "passive-fixture",
    }
    result = ADAPTERS["subdomain_takeover"].evaluate(observe(context, "dns-a", facts))
    assert result.outcome == "inconclusive"


def test_independent_verifier_confirms_reproducible_jwt_violation(context):
    facts = {
        "signature_valid": True, "issuer_valid": True, "audience_valid": True,
        "algorithm_allowed": False, "key_source_trusted": True, "expiry_valid": True,
    }
    primary = ADAPTERS["jwt"].evaluate(observe(context, "primary-adapter", facts))
    verified = independently_verify(primary, observe(context, "independent-adapter", facts, 1_800_000_001))
    assert verified.status == "confirmed"
    assert verified.verifier == "independent-invariant-verifier"


def test_same_adapter_cannot_claim_independent_verification(context):
    facts = {
        "signature_valid": True, "issuer_valid": True, "audience_valid": True,
        "algorithm_allowed": False, "key_source_trusted": True, "expiry_valid": True,
    }
    primary = ADAPTERS["jwt"].evaluate(observe(context, "same-adapter", facts))
    with pytest.raises(ValidationInputError):
        independently_verify(primary, observe(context, "same-adapter", facts, 1_800_000_001))


def test_scope_mismatch_rejected_by_verifier(context):
    facts = {
        "signature_valid": True, "issuer_valid": True, "audience_valid": True,
        "algorithm_allowed": False, "key_source_trusted": True, "expiry_valid": True,
    }
    primary = ADAPTERS["jwt"].evaluate(observe(context, "jwt-a", facts))
    other = AuthorizedContext("project-2", "scope-2", context.target, True, True)
    with pytest.raises(ValidationInputError):
        independently_verify(primary, observe(other, "jwt-b", facts, 1_800_000_001))


def test_raw_secrets_are_rejected_from_evidence(context):
    facts = {"cookie": "session=secret"}
    with pytest.raises(ValidationInputError):
        ADAPTERS["information_disclosure"].evaluate(observe(context, "info-a", facts))
