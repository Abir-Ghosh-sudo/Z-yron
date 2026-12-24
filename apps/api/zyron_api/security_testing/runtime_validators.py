"""Runtime validation primitives that consume supplied fixtures and never contact targets.

Network/provider/browser orchestration is deliberately injected by deployment adapters.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from typing import Any
from urllib.parse import urlsplit


JWT_ALGORITHMS = frozenset({
    "RS256", "RS384", "RS512", "PS256", "PS384", "PS512",
    "ES256", "ES384", "ES512", "EdDSA",
})


def verify_jwt_with_jwks(
    token: str, jwks_document: str, *, issuer: str, audience: str,
    leeway_seconds: int = 30,
) -> dict[str, Any]:
    """Verify a JWT against an explicitly supplied trusted JWKS document.

    The JWKS is treated as configuration supplied by the caller; this function does
    not fetch jku/x5u URLs or trust token-controlled key locations.
    """
    if not isinstance(token, str) or len(token) > 16_384:
        raise ValueError("JWT is missing or exceeds the size limit")
    if not isinstance(jwks_document, str) or len(jwks_document.encode()) > 512_000:
        raise ValueError("JWKS document is missing or exceeds the size limit")
    if not isinstance(issuer, str) or not issuer.startswith("https://") or len(issuer) > 2048:
        raise ValueError("An exact HTTPS issuer is required")
    if not isinstance(audience, str) or not audience or len(audience) > 512:
        raise ValueError("An expected audience is required")
    if type(leeway_seconds) is not int or not 0 <= leeway_seconds <= 120:
        raise ValueError("JWT leeway must be between zero and 120 seconds")
    try:
        import jwt
        from jwt import PyJWKSet
        data = json.loads(jwks_document)
        if not isinstance(data, dict) or not isinstance(data.get("keys"), list) or not 1 <= len(data["keys"]) <= 100:
            raise ValueError("JWKS must contain between one and 100 keys")
        key_set = PyJWKSet.from_dict(data)
        header = jwt.get_unverified_header(token)
        algorithm = header.get("alg")
        kid = header.get("kid")
        if algorithm not in JWT_ALGORITHMS or not isinstance(kid, str) or not kid:
            raise ValueError("JWT must use an allowed algorithm and a key identifier")
        candidates = [item for item in key_set.keys if item.key_id == kid]
        if len(candidates) != 1:
            raise ValueError("JWT key identifier did not resolve to exactly one trusted JWKS key")
        signing_key = candidates[0]
        if signing_key.key_type == "oct":
            raise ValueError("Symmetric JWKS keys are not accepted by this verifier")
        if signing_key.algorithm_name and signing_key.algorithm_name != algorithm:
            raise ValueError("JWT algorithm does not match the selected JWKS key algorithm")
        if signing_key.public_key_use not in (None, "sig"):
            raise ValueError("Selected JWKS key is not designated for signatures")
        claims = jwt.decode(
            token, signing_key.key, algorithms=[algorithm], issuer=issuer,
            audience=audience, leeway=leeway_seconds,
            options={"require": ["exp", "iss", "aud"], "verify_signature": True,
                     "verify_exp": True, "verify_iss": True, "verify_aud": True},
        )
    except ImportError as exc:
        raise RuntimeError("PyJWT crypto dependency is unavailable") from exc
    except ValueError:
        raise
    except Exception as exc:
        # Do not return raw exception text: it may contain token/key material.
        return {"verified": False, "reason": type(exc).__name__,
                "signature_checked": True, "claims_returned": False}
    return {
        "verified": True, "signature_checked": True,
        "issuer_valid": True, "audience_valid": True,
        "algorithm": algorithm, "key_id_fingerprint": hashlib.sha256(kid.encode()).hexdigest()[:16],
        "claim_names": sorted(str(name) for name in claims)[:64],
        "claims_returned": False,
    }


def validate_oauth_callback(
    *, expected_state: str, returned_state: str | None,
    expected_issuer: str | None = None, returned_issuer: str | None = None,
    expected_nonce: str | None = None, returned_nonce: str | None = None,
    authorization_code: str | None = None, error: str | None = None,
) -> dict[str, Any]:
    """Validate callback correlation fields without exchanging or logging the code."""
    if not isinstance(expected_state, str) or not 16 <= len(expected_state) <= 512:
        raise ValueError("Expected state must be a bounded high-entropy value")
    state_ok = isinstance(returned_state, str) and hmac.compare_digest(expected_state, returned_state)
    issuer_ok = None
    if expected_issuer is not None:
        issuer_ok = (isinstance(returned_issuer, str)
                     and hmac.compare_digest(expected_issuer, returned_issuer))
    nonce_ok = None
    if expected_nonce is not None:
        nonce_ok = (isinstance(returned_nonce, str)
                    and hmac.compare_digest(expected_nonce, returned_nonce))
    code_present = isinstance(authorization_code, str) and 1 <= len(authorization_code) <= 4096
    return {
        "state_valid": state_ok, "issuer_valid": issuer_ok, "nonce_valid": nonce_ok,
        "authorization_code_present": code_present, "provider_error_present": bool(error),
        "callback_correlated": state_ok and issuer_ok is not False and nonce_ok is not False and not error,
        "code_exchanged": False,
        "warning": "Callback correlation only; token exchange and ID-token signature verification are separate steps.",
    }


def review_oidc_discovery(document: str, *, expected_issuer: str) -> dict[str, Any]:
    """Review supplied OIDC discovery metadata; never fetches the discovery URL."""
    if not isinstance(document, str) or len(document.encode()) > 512_000:
        raise ValueError("OIDC discovery document is missing or oversized")
    if not isinstance(expected_issuer, str) or not expected_issuer.startswith("https://"):
        raise ValueError("Expected issuer must be HTTPS")
    try:
        data = json.loads(document)
    except json.JSONDecodeError as exc:
        raise ValueError("OIDC discovery document must be JSON") from exc
    if not isinstance(data, dict):
        raise ValueError("OIDC discovery document must be an object")
    issuer = data.get("issuer")
    issuer_valid = isinstance(issuer, str) and hmac.compare_digest(issuer.rstrip("/"), expected_issuer.rstrip("/"))
    findings: list[str] = []
    if not issuer_valid:
        findings.append("issuer_mismatch")
    for name in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        value = data.get(name)
        parsed = urlsplit(value) if isinstance(value, str) else None
        if parsed is None or parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
            findings.append(name + "_not_trusted_https_url")
    return {"issuer_valid": issuer_valid, "endpoints_present": {
        name: isinstance(data.get(name), str) for name in
        ("authorization_endpoint", "token_endpoint", "jwks_uri")},
        "findings": findings, "network_requests": 0}


def analyze_graphql_query_complexity(
    document: str, *, maximum_depth: int = 8, maximum_fields: int = 200,
) -> dict[str, Any]:
    """Conservative bounded GraphQL selection-depth/field counter.

    This is a static query-shape guard, not a server-side resolver cost model. Fragment
    spreads are marked inconclusive rather than guessed.
    """
    if not isinstance(document, str) or not document.strip() or len(document.encode()) > 256_000:
        raise ValueError("GraphQL query is empty or oversized")
    if not 1 <= maximum_depth <= 32 or not 1 <= maximum_fields <= 5000:
        raise ValueError("GraphQL complexity bounds are outside safe limits")
    tokens: list[str] = []
    i = 0
    while i < len(document):
        char = document[i]
        if char.isspace() or char == ",":
            i += 1
            continue
        if char == "#":
            end = document.find("\n", i)
            i = len(document) if end < 0 else end + 1
            continue
        if document.startswith('"""', i):
            end = document.find('"""', i + 3)
            if end < 0:
                raise ValueError("Unterminated GraphQL block string")
            tokens.append("STRING")
            i = end + 3
            continue
        if char == '"':
            i += 1
            escaped = False
            while i < len(document):
                current = document[i]
                i += 1
                if current == '"' and not escaped:
                    break
                if current == "\\" and not escaped:
                    escaped = True
                else:
                    escaped = False
            else:
                raise ValueError("Unterminated GraphQL string")
            tokens.append("STRING")
            continue
        if char.isalpha() or char == "_":
            start = i
            i += 1
            while i < len(document) and (document[i].isalnum() or document[i] == "_"):
                i += 1
            tokens.append(document[start:i])
            continue
        if char in "{}!$():=@[]|&.":
            if document.startswith("...", i):
                tokens.append("...")
                i += 3
            else:
                tokens.append(char)
                i += 1
            continue
        if char.isdigit() or char == "-":
            start = i
            i += 1
            while i < len(document) and (document[i].isdigit() or document[i] in ".eE+-"):
                i += 1
            tokens.append("NUMBER")
            continue
        raise ValueError("Unsupported token in GraphQL document")
    depth = 0
    maximum_seen = 0
    fields = 0
    in_selection = False
    fragment_spread = False
    for index, token in enumerate(tokens):
        if token == "...":
            fragment_spread = True
        if token == "{":
            depth += 1
            in_selection = True
            maximum_seen = max(maximum_seen, depth)
        elif token == "}":
            depth -= 1
            if depth < 0:
                raise ValueError("Unbalanced GraphQL selection braces")
        elif in_selection and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", token):
            previous = tokens[index - 1] if index else ""
            following = tokens[index + 1] if index + 1 < len(tokens) else ""
            if previous not in {"@", "$", ":", "."} and following not in {":"}:
                if token not in {"query", "mutation", "subscription", "fragment", "on"}:
                    fields += 1
    if depth != 0 or maximum_seen == 0:
        raise ValueError("GraphQL document has unbalanced or missing selection sets")
    reasons = []
    if maximum_seen > maximum_depth:
        reasons.append("depth_limit_exceeded")
    if fields > maximum_fields:
        reasons.append("field_limit_exceeded")
    if fragment_spread:
        reasons.append("fragment_spread_requires_expansion")
    return {
        "maximum_selection_depth": maximum_seen, "field_count_estimate": fields,
        "configured_maximum_depth": maximum_depth, "configured_maximum_fields": maximum_fields,
        "within_configured_limits": not reasons, "inconclusive": fragment_spread,
        "reasons": reasons,
        "note": "Static shape estimate only; aliases, fragments, directives, resolver costs and server policy require runtime-aware analysis.",
    }
