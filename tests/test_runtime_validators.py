import json
from datetime import UTC, datetime, timedelta

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from zyron_api.security_testing.runtime_validators import (
    analyze_graphql_query_complexity,
    review_oidc_discovery,
    validate_oauth_callback,
    verify_jwt_with_jwks,
)


def _signed_token():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private.public_key()))
    public_jwk.update({"kid": "test-key", "use": "sig", "alg": "RS256"})
    now = datetime.now(UTC)
    token = jwt.encode(
        {"iss": "https://issuer.example", "aud": "zyron-test",
         "iat": now, "exp": now + timedelta(minutes=5), "sub": "synthetic-user"},
        private, algorithm="RS256", headers={"kid": "test-key"},
    )
    return token, json.dumps({"keys": [public_jwk]})


def test_jwks_verifier_checks_signature_issuer_and_audience():
    token, jwks = _signed_token()
    result = verify_jwt_with_jwks(
        token, jwks, issuer="https://issuer.example", audience="zyron-test"
    )
    assert result["verified"] is True
    assert result["signature_checked"] is True
    assert "sub" not in result


def test_jwks_verifier_rejects_wrong_audience():
    token, jwks = _signed_token()
    result = verify_jwt_with_jwks(
        token, jwks, issuer="https://issuer.example", audience="wrong-audience"
    )
    assert result["verified"] is False
    assert result["signature_checked"] is True


def test_jwks_verifier_rejects_duplicate_kid():
    token, jwks = _signed_token()
    document = json.loads(jwks)
    document["keys"].append(document["keys"][0])
    with pytest.raises(ValueError, match="exactly one"):
        verify_jwt_with_jwks(
            token, json.dumps(document), issuer="https://issuer.example", audience="zyron-test"
        )


def test_oauth_callback_requires_matching_state_and_optional_issuer_nonce():
    result = validate_oauth_callback(
        expected_state="s" * 32, returned_state="s" * 32,
        expected_issuer="https://issuer.example", returned_issuer="https://issuer.example",
        expected_nonce="n" * 32, returned_nonce="n" * 32,
        authorization_code="synthetic-code",
    )
    assert result["callback_correlated"] is True
    assert result["code_exchanged"] is False


def test_oauth_callback_rejects_state_mismatch():
    result = validate_oauth_callback(
        expected_state="s" * 32, returned_state="wrong",
        authorization_code="synthetic-code",
    )
    assert result["callback_correlated"] is False


def test_oidc_discovery_requires_exact_expected_issuer_and_https_endpoints():
    doc = json.dumps({
        "issuer": "https://issuer.example",
        "authorization_endpoint": "https://issuer.example/authorize",
        "token_endpoint": "https://issuer.example/token",
        "jwks_uri": "https://issuer.example/keys",
    })
    result = review_oidc_discovery(doc, expected_issuer="https://issuer.example")
    assert result["issuer_valid"] is True
    assert result["findings"] == []
    assert result["network_requests"] == 0


def test_graphql_complexity_reports_depth_and_fragment_uncertainty():
    result = analyze_graphql_query_complexity(
        "query { user { profile { email } } }", maximum_depth=2
    )
    assert result["maximum_selection_depth"] == 3
    assert result["within_configured_limits"] is False
    fragment = analyze_graphql_query_complexity("query { user { ...UserFields } }")
    assert fragment["inconclusive"] is True
    assert "fragment_spread_requires_expansion" in fragment["reasons"]


def test_graphql_complexity_rejects_unbalanced_selection():
    with pytest.raises(ValueError, match="unbalanced"):
        analyze_graphql_query_complexity("query { user { id }")
