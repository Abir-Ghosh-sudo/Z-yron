"""Bounded, non-destructive security validators for supplied schemas and test evidence.

These validators never send exploit payloads or contact hosts. Network inspection is
implemented separately and requires an immutable, attested scope snapshot.
"""
from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit


@dataclass(frozen=True, slots=True)
class ValidationFinding:
    rule_id: str
    technique_id: int
    title: str
    severity: str
    confidence: float
    status: str
    evidence: dict[str, Any]
    remediation: str


def _finding(rule_id: str, technique_id: int, title: str, severity: str,
             confidence: float, evidence: dict[str, Any], remediation: str) -> dict[str, Any]:
    return asdict(ValidationFinding(rule_id, technique_id, title, severity,
                                    confidence, "potential", evidence, remediation))


def _bounded_document(document: str, *, maximum: int = 2_000_000) -> None:
    if not isinstance(document, str) or not document.strip():
        raise ValueError("A non-empty document is required")
    if len(document.encode("utf-8")) > maximum:
        raise ValueError("Document exceeds the configured size limit")


def decode_jwt_unverified(token: str) -> dict[str, Any]:
    """Decode JWT metadata for review only. This deliberately does not verify a signature."""
    if not isinstance(token, str) or len(token) > 16_384:
        raise ValueError("JWT is missing or exceeds the size limit")
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("JWT must contain exactly three compact segments")

    def decode(segment: str) -> dict[str, Any]:
        if not re.fullmatch(r"[A-Za-z0-9_-]*", segment):
            raise ValueError("JWT contains invalid base64url characters")
        padded = segment + "=" * (-len(segment) % 4)
        try:
            value = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
        except (ValueError, UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError("JWT segment is not valid JSON") from exc
        if not isinstance(value, dict):
            raise ValueError("JWT header and claims must be JSON objects")
        return value

    header, claims = decode(parts[0]), decode(parts[1])
    findings: list[dict[str, Any]] = []
    algorithm = header.get("alg")
    if algorithm == "none":
        findings.append(_finding("ZY-JWT-NONE-001", 21, "JWT permits the none algorithm",
            "critical", .99, {"header_alg": "none"},
            "Reject unsigned tokens and pin an explicit algorithm allowlist."))
    if algorithm not in {"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512", "EdDSA"}:
        findings.append(_finding("ZY-JWT-ALG-001", 21, "JWT algorithm is absent or outside the recommended asymmetric allowlist",
            "high", .82, {"header_alg": str(algorithm)[:32]},
            "Pin a deployment-approved asymmetric signing algorithm; never trust the token header to select policy."))
    if "kid" in header and (not isinstance(header["kid"], str) or len(header["kid"]) > 128):
        findings.append(_finding("ZY-JWT-KID-001", 21, "JWT key identifier has an invalid shape",
            "medium", .7, {"kid_type": type(header["kid"]).__name__},
            "Resolve key identifiers only through a bounded server-side key set."))
    now = datetime.now(UTC).timestamp()
    for claim in ("exp", "iat", "nbf"):
        if claim in claims and (not isinstance(claims[claim], (int, float)) or isinstance(claims[claim], bool)):
            findings.append(_finding("ZY-JWT-CLAIM-001", 21, f"JWT {claim} claim is not numeric",
                "medium", .78, {"claim": claim}, "Validate registered JWT claims with strict types and bounded clock skew."))
    if "exp" not in claims:
        findings.append(_finding("ZY-JWT-EXP-001", 21, "JWT has no expiration claim",
            "high", .84, {"claim_missing": "exp"}, "Require short-lived tokens with an expiration claim."))
    elif isinstance(claims["exp"], (int, float)) and not isinstance(claims["exp"], bool) and claims["exp"] < now:
        findings.append(_finding("ZY-JWT-EXPIRED-001", 21, "JWT is expired",
            "info", .99, {"expired": True}, "Reject expired tokens at the verification boundary."))
    if not claims.get("iss"):
        findings.append(_finding("ZY-JWT-ISS-001", 21, "JWT issuer claim is missing",
            "medium", .7, {"claim_missing": "iss"}, "Validate the exact trusted issuer."))
    if not claims.get("aud"):
        findings.append(_finding("ZY-JWT-AUD-001", 21, "JWT audience claim is missing",
            "medium", .7, {"claim_missing": "aud"}, "Validate the expected audience for each relying service."))
    return {"verified": False, "signature_checked": False, "algorithm": algorithm,
            "claims_present": sorted(str(key) for key in claims)[:64],
            "findings": findings,
            "warning": "Unverified token metadata only; never use this result to authenticate a request."}


def validate_oauth_configuration(config: dict[str, Any]) -> list[dict[str, Any]]:
    """Review OAuth/OIDC client settings without contacting an identity provider."""
    if not isinstance(config, dict) or len(config) > 64:
        raise ValueError("OAuth configuration must be a bounded object")
    findings: list[dict[str, Any]] = []
    redirects = config.get("redirect_uris", [])
    if not isinstance(redirects, list) or len(redirects) > 32:
        raise ValueError("redirect_uris must be a list of at most 32 entries")
    normalized: set[str] = set()
    for value in redirects:
        if not isinstance(value, str) or len(value) > 2048:
            findings.append(_finding("ZY-OAUTH-REDIRECT-001", 22, "OAuth redirect URI is malformed",
                "high", .9, {"value_type": type(value).__name__},
                "Register exact redirect URIs and reject wildcard or request-derived destinations."))
            continue
        parsed = urlsplit(value)
        if parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1", "::1"}:
            findings.append(_finding("ZY-OAUTH-REDIRECT-002", 22, "OAuth redirect URI does not use HTTPS",
                "high", .92, {"host": parsed.hostname or ""}, "Use HTTPS redirect URIs outside loopback development."))
        if parsed.username or parsed.password or parsed.fragment or "*" in value:
            findings.append(_finding("ZY-OAUTH-REDIRECT-003", 22, "OAuth redirect URI contains unsafe components",
                "high", .9, {"has_credentials": bool(parsed.username or parsed.password),
                              "has_fragment": bool(parsed.fragment), "has_wildcard": "*" in value},
                "Use exact, credential-free redirect URI registrations."))
        if value in normalized:
            findings.append(_finding("ZY-OAUTH-REDIRECT-004", 22, "Duplicate OAuth redirect URI",
                "low", .7, {"duplicate": True}, "Keep redirect URI registrations unique."))
        normalized.add(value)
    if config.get("pkce_required") is not True or str(config.get("pkce_method", "")).upper() != "S256":
        findings.append(_finding("ZY-OAUTH-PKCE-001", 22, "OAuth PKCE S256 is not explicitly required",
            "high", .9, {"pkce_required": config.get("pkce_required"),
                          "pkce_method": config.get("pkce_method")},
            "Require PKCE with S256 for authorization-code clients."))
    if config.get("state_required") is not True:
        findings.append(_finding("ZY-OAUTH-STATE-001", 22, "OAuth state validation is not explicitly required",
            "high", .84, {"state_required": config.get("state_required")},
            "Generate and validate a one-time unpredictable state value."))
    if config.get("response_type", "code") != "code":
        findings.append(_finding("ZY-OAUTH-FLOW-001", 22, "OAuth response type is not authorization code",
            "medium", .8, {"response_type": str(config.get("response_type"))[:40]},
            "Prefer authorization code flow with PKCE; avoid implicit flow."))
    issuer = config.get("issuer")
    if issuer is not None and (not isinstance(issuer, str) or urlsplit(issuer).scheme != "https"):
        findings.append(_finding("ZY-OIDC-ISSUER-001", 22, "OIDC issuer is not an HTTPS URL",
            "high", .9, {"issuer_type": type(issuer).__name__},
            "Pin the exact HTTPS issuer and validate discovery metadata against it."))
    return findings


def _parse_schema_document(document: str) -> dict[str, Any]:
    _bounded_document(document)
    try:
        parsed = json.loads(document)
    except json.JSONDecodeError:
        try:
            import yaml  # type: ignore[import-not-found]
        except ImportError as exc:
            raise ValueError("Schema is not JSON; install PyYAML to review YAML documents") from exc
        parsed = yaml.safe_load(document)
    if not isinstance(parsed, dict):
        raise ValueError("Schema root must be an object")
    return parsed


def review_openapi_document(document: str) -> dict[str, Any]:
    """Review an OpenAPI JSON/YAML document; no endpoint is contacted."""
    spec = _parse_schema_document(document)
    version = str(spec.get("openapi", ""))
    if not version.startswith("3."):
        raise ValueError("Only OpenAPI 3.x documents are supported")
    paths = spec.get("paths", {})
    if not isinstance(paths, dict) or len(paths) > 5000:
        raise ValueError("OpenAPI paths must be a bounded object")
    findings: list[dict[str, Any]] = []
    operations = 0
    unsecured: list[str] = []
    methods = {"get", "post", "put", "patch", "delete", "options", "head", "trace"}
    global_security = spec.get("security")
    for path, path_item in paths.items():
        if not isinstance(path, str) or not isinstance(path_item, dict):
            continue
        for method, operation in path_item.items():
            if method.lower() not in methods or not isinstance(operation, dict):
                continue
            operations += 1
            effective_security = operation.get("security", global_security)
            if effective_security == [] or effective_security is None:
                unsecured.append(f"{method.upper()} {path}"[:300])
            params = operation.get("parameters", [])
            if isinstance(params, list):
                for parameter in params:
                    if isinstance(parameter, dict) and parameter.get("in") == "path":
                        name = str(parameter.get("name", "")).lower()
                        if any(word in name for word in ("id", "user", "account", "tenant", "order")):
                            findings.append(_finding("ZY-API-IDOR-REVIEW-001", 16,
                                "Object identifier path parameter needs object-level authorization review",
                                "medium", .62, {"operation": f"{method.upper()} {path}"[:300],
                                "parameter": name[:80]},
                                "Verify access with two separately provisioned test identities and known ownership policy."))
    if unsecured:
        findings.append(_finding("ZY-API-AUTH-001", 33, "OpenAPI operations have no declared security requirement",
            "high", .78, {"operation_count": operations, "unsecured_operations": unsecured[:100]},
            "Declare authentication requirements per operation; explicitly document intentionally public routes."))
    schemes = spec.get("components", {}).get("securitySchemes", {}) if isinstance(spec.get("components"), dict) else {}
    if not isinstance(schemes, dict):
        schemes = {}
    for name, scheme in schemes.items():
        if not isinstance(scheme, dict):
            continue
        if scheme.get("type") == "http" and scheme.get("scheme") == "bearer" and scheme.get("bearerFormat") == "JWT":
            pass
        if scheme.get("type") == "apiKey" and scheme.get("in") == "query":
            findings.append(_finding("ZY-API-KEY-QUERY-001", 40, "API key is transmitted in a query parameter",
                "high", .88, {"scheme": str(name)[:80]},
                "Transmit API credentials in authorization headers and redact them from logs."))
    return {"format": "openapi", "version": version, "operation_count": operations,
            "security_scheme_count": len(schemes), "findings": findings,
            "execution": "offline-schema-review", "network_requests": 0}


def review_graphql_document(document: str) -> dict[str, Any]:
    """Review GraphQL SDL or introspection JSON using bounded lexical structure checks."""
    _bounded_document(document)
    findings: list[dict[str, Any]] = []
    introspection = False
    types = 0
    if document.lstrip().startswith("{"):
        try:
            data = json.loads(document)
        except json.JSONDecodeError as exc:
            raise ValueError("GraphQL introspection document is invalid JSON") from exc
        schema = data.get("data", {}).get("__schema") if isinstance(data, dict) else None
        if not isinstance(schema, dict):
            raise ValueError("JSON is not a GraphQL introspection response")
        introspection = True
        raw_types = schema.get("types", [])
        types = len(raw_types) if isinstance(raw_types, list) else 0
        for item in raw_types[:5000] if isinstance(raw_types, list) else []:
            if isinstance(item, dict) and item.get("name") in {"Query", "Mutation", "Subscription"}:
                fields = item.get("fields", [])
                if isinstance(fields, list) and len(fields) > 500:
                    findings.append(_finding("ZY-GQL-COMPLEXITY-001", 32,
                        "GraphQL root type exposes a very large field set", "medium", .62,
                        {"root_type": item.get("name"), "field_count": len(fields)},
                        "Apply query depth, complexity, pagination and resolver-level authorization limits."))
    else:
        if not re.search(r"\b(schema|type\s+Query)\b", document):
            raise ValueError("GraphQL SDL must declare a schema or Query type")
        types = len(re.findall(r"\btype\s+[A-Za-z_][A-Za-z0-9_]*", document))
        if re.search(r"\b(Introspection|__schema|__type)\b", document):
            findings.append(_finding("ZY-GQL-INTROSPECTION-REVIEW-001", 32,
                "GraphQL document references introspection fields", "info", .45,
                {"introspection_reference_present": True},
                "Set introspection policy per environment; this source document alone cannot prove runtime exposure."))
    return {"format": "graphql", "type_count": types, "introspection_response": introspection,
            "findings": findings, "execution": "offline-schema-review", "network_requests": 0}


def evidence_digest(evidence: dict[str, Any]) -> str:
    """Stable SHA-256 digest for a bounded evidence object."""
    if not isinstance(evidence, dict) or len(json.dumps(evidence, default=str)) > 16_384:
        raise ValueError("Evidence must be a bounded JSON object")
    canonical = json.dumps(evidence, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_evidence_record(record: dict[str, Any]) -> dict[str, Any]:
    """Verify evidence integrity and provenance shape; this does not prove exploitability."""
    if not isinstance(record, dict):
        return {"verified": False, "reason": "invalid_record"}
    required = {"check_id", "target", "observed_at", "details", "digest"}
    if not required.issubset(record):
        return {"verified": False, "reason": "missing_fields"}
    if not all(isinstance(record[key], str) and 1 <= len(record[key]) <= 2048
               for key in ("check_id", "target", "observed_at", "digest")):
        return {"verified": False, "reason": "invalid_identity_fields"}
    if not isinstance(record["details"], dict):
        return {"verified": False, "reason": "invalid_details"}
    try:
        expected = evidence_digest({key: record[key] for key in ("check_id", "target", "observed_at", "details")})
    except (TypeError, ValueError):
        return {"verified": False, "reason": "invalid_evidence_payload"}
    return {"verified": expected == record["digest"],
            "reason": "digest_match" if expected == record["digest"] else "digest_mismatch",
            "integrity_only": True, "exploitability_confirmed": False}
