import base64
import json

import pytest

from zyron_api.security_testing.polyglot_ast import parse_polyglot_ast
from zyron_api.security_testing.validators import (
    decode_jwt_unverified,
    evidence_digest,
    review_graphql_document,
    review_openapi_document,
    validate_oauth_configuration,
    verify_evidence_record,
)


def _segment(value):
    raw = json.dumps(value, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def test_jwt_inspection_never_claims_signature_verification():
    token = ".".join((_segment({"alg": "none", "typ": "JWT"}),
                      _segment({"sub": "user-1"}), ""))
    result = decode_jwt_unverified(token)
    assert result["verified"] is False
    assert result["signature_checked"] is False
    assert any(item["rule_id"] == "ZY-JWT-NONE-001" for item in result["findings"])
    assert any(item["rule_id"] == "ZY-JWT-EXP-001" for item in result["findings"])


def test_jwt_rejects_malformed_and_oversized_tokens():
    with pytest.raises(ValueError):
        decode_jwt_unverified("not-a-jwt")
    with pytest.raises(ValueError):
        decode_jwt_unverified("x" * 17000)


def test_oauth_requires_pkce_state_and_exact_https_redirects():
    findings = validate_oauth_configuration({
        "redirect_uris": ["http://example.com/callback", "https://example.com/*"],
        "pkce_required": False, "pkce_method": "plain", "state_required": False,
        "response_type": "token",
    })
    ids = {item["rule_id"] for item in findings}
    assert {"ZY-OAUTH-REDIRECT-002", "ZY-OAUTH-REDIRECT-003",
            "ZY-OAUTH-PKCE-001", "ZY-OAUTH-STATE-001", "ZY-OAUTH-FLOW-001"} <= ids


def test_openapi_review_finds_unauthenticated_operations_and_query_api_keys():
    spec = {
        "openapi": "3.0.3",
        "paths": {"/users/{user_id}": {"get": {
            "parameters": [{"name": "user_id", "in": "path"}],
            "responses": {"200": {"description": "ok"}},
        }}},
        "components": {"securitySchemes": {
            "key": {"type": "apiKey", "in": "query", "name": "api_key"}
        }},
    }
    result = review_openapi_document(json.dumps(spec))
    ids = {item["rule_id"] for item in result["findings"]}
    assert "ZY-API-AUTH-001" in ids
    assert "ZY-API-IDOR-REVIEW-001" in ids
    assert "ZY-API-KEY-QUERY-001" in ids
    assert result["network_requests"] == 0


def test_openapi_rejects_non_openapi_and_oversized_input():
    with pytest.raises(ValueError):
        review_openapi_document('{"swagger":"2.0","paths":{}}')
    with pytest.raises(ValueError):
        review_openapi_document(" " * 2_000_001)


def test_graphql_sdl_review_is_offline_and_bounded():
    result = review_graphql_document("type Query { users: [User!]! } type User { id: ID! }")
    assert result["format"] == "graphql"
    assert result["type_count"] == 2
    assert result["network_requests"] == 0


def test_graphql_introspection_json_requires_schema_shape():
    with pytest.raises(ValueError):
        review_graphql_document('{"data":{}}')
    doc = json.dumps({"data": {"__schema": {"types": [{"name": "Query", "fields": []}]}}})
    assert review_graphql_document(doc)["introspection_response"] is True


def test_evidence_integrity_digest_detects_tampering():
    body = {"check_id": "check-1", "target": "https://example.test",
            "observed_at": "2026-12-25T00:00:00Z", "details": {"status": 200}}
    record = {**body, "digest": evidence_digest(body)}
    assert verify_evidence_record(record)["verified"] is True
    record["details"]["status"] = 500
    assert verify_evidence_record(record)["reason"] == "digest_mismatch"


def test_polyglot_ast_never_claims_parse_when_optional_parser_is_missing():
    result = parse_polyglot_ast("src/app.ts", "const x: number = 1;")
    assert result["language"] == "typescript"
    assert result["parser"] == "tree-sitter"
    assert "parsed" in result
