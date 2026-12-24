"""Fail-closed primitives for authorized runtime security assessments.

This module provides reusable policy/evidence primitives. Provider-specific OAuth,
browser, cloud and parser adapters must call these guards; a registry entry alone
is never treated as a completed vulnerability check.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import urlsplit, urlunsplit

from zyron_api.security_testing.catalog import TECHNIQUES

_HOST = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\\.)*[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
_ALLOWED_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_SENSITIVE_HEADERS = frozenset({"authorization", "cookie", "set-cookie", "proxy-authorization"})


class AssessmentPolicyError(ValueError):
    """Raised when an assessment request is outside its immutable safe policy."""


@dataclass(frozen=True, slots=True)
class AuthorizedScope:
    """Immutable target boundary captured when an assessment is authorized."""

    scope_id: str
    project_id: str
    owner_id: str
    allowed_hosts: frozenset[str]
    expires_at: int
    allow_subdomains: bool = False

    def validate(self, *, now: int | None = None) -> None:
        current = int(time.time()) if now is None else now
        if not self.scope_id or not self.project_id or not self.owner_id:
            raise AssessmentPolicyError("scope identity is incomplete")
        if type(self.expires_at) is not int or self.expires_at <= current:
            raise AssessmentPolicyError("authorized scope is expired")
        if not self.allowed_hosts:
            raise AssessmentPolicyError("authorized scope has no hosts")
        for host in self.allowed_hosts:
            if not isinstance(host, str) or not _HOST.fullmatch(host):
                raise AssessmentPolicyError("scope contains an invalid hostname")


def normalize_target(url: str, scope: AuthorizedScope, *, now: int | None = None) -> str:
    """Return a normalized HTTPS URL only when its host is inside the scope."""
    scope.validate(now=now)
    if not isinstance(url, str) or len(url) > 4096:
        raise AssessmentPolicyError("target URL is missing or too long")
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise AssessmentPolicyError("only credential-free HTTPS targets are allowed")
    if parsed.port not in (None, 443):
        raise AssessmentPolicyError("non-standard target ports are not allowed")
    host = parsed.hostname.rstrip(".").lower()
    if not _HOST.fullmatch(host):
        raise AssessmentPolicyError("invalid target hostname")
    allowed = {item.lower().rstrip(".") for item in scope.allowed_hosts}
    permitted = host in allowed or (
        scope.allow_subdomains and any(host.endswith("." + root) for root in allowed)
    )
    if not permitted:
        raise AssessmentPolicyError("target host is outside the authorized scope")
    path = parsed.path or "/"
    if any(part == ".." for part in path.split("/")):
        raise AssessmentPolicyError("path traversal is not allowed in target URLs")
    return urlunsplit(("https", host, path, parsed.query, ""))


@dataclass(frozen=True, slots=True)
class SafeProbe:
    """A bounded, non-destructive request description; never follows redirects."""

    technique_id: int
    method: str
    url: str
    headers: tuple[tuple[str, str], ...] = ()
    body: bytes = b""
    timeout_seconds: float = 5.0
    maximum_response_bytes: int = 256_000

    def validate(self, scope: AuthorizedScope, *, now: int | None = None) -> SafeProbe:
        if self.technique_id not in {item.id for item in TECHNIQUES}:
            raise AssessmentPolicyError("unknown technique identifier")
        if self.method not in _ALLOWED_METHODS:
            raise AssessmentPolicyError("only GET, HEAD and OPTIONS probes are allowed by default")
        normalize_target(self.url, scope, now=now)
        if len(self.body) > 0:
            raise AssessmentPolicyError("request bodies require a separately reviewed adapter")
        if not 0.1 <= self.timeout_seconds <= 10:
            raise AssessmentPolicyError("probe timeout must be between 0.1 and 10 seconds")
        if type(self.maximum_response_bytes) is not int or not 1 <= self.maximum_response_bytes <= 1_000_000:
            raise AssessmentPolicyError("response limit must be between 1 byte and 1 MB")
        if len(self.headers) > 24:
            raise AssessmentPolicyError("too many request headers")
        for key, value in self.headers:
            if not isinstance(key, str) or not isinstance(value, str):
                raise AssessmentPolicyError("headers must be string pairs")
            if key.lower() in _SENSITIVE_HEADERS:
                raise AssessmentPolicyError("credentials and session cookies must be injected by a secret provider")
            if "\\r" in key + value or "\\n" in key + value or len(value) > 2048:
                raise AssessmentPolicyError("invalid or oversized request header")
        return self


@dataclass(frozen=True, slots=True)
class RuntimeEvidence:
    """Signed evidence envelope; raw credentials and response bodies are forbidden."""

    evidence_id: str
    scope_id: str
    project_id: str
    technique_id: int
    target: str
    observed_at: int
    adapter: str
    adapter_version: str
    outcome: str
    request_fingerprint: str
    response_fingerprint: str
    provenance: str
    digest: str
    signature: str


class ReplayStore(Protocol):
    """Atomic nonce/evidence-id store implemented by persistent storage."""

    async def consume_once(self, key: str, expires_at: int) -> bool: ...


def _evidence_payload(*, evidence_id: str, scope_id: str, project_id: str,
    technique_id: int, target: str, observed_at: int, adapter: str,
    adapter_version: str, outcome: str, request_fingerprint: str,
    response_fingerprint: str, provenance: str) -> bytes:
    payload = {
        "adapter": adapter, "adapter_version": adapter_version,
        "evidence_id": evidence_id, "observed_at": observed_at,
        "outcome": outcome, "project_id": project_id,
        "provenance": provenance, "request_fingerprint": request_fingerprint,
        "response_fingerprint": response_fingerprint, "scope_id": scope_id,
        "target": target, "technique_id": technique_id,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def create_runtime_evidence(*, evidence_id: str, scope: AuthorizedScope,
    technique_id: int, target: str, observed_at: int, adapter: str,
    adapter_version: str, outcome: str, request_fingerprint: str,
    response_fingerprint: str, provenance: str, signing_key: bytes) -> RuntimeEvidence:
    """Create a signed envelope bound to exact project, scope, target and adapter."""
    scope.validate(now=observed_at)
    normalized = normalize_target(target, scope, now=observed_at)
    if technique_id not in {item.id for item in TECHNIQUES}:
        raise AssessmentPolicyError("unknown technique identifier")
    if not signing_key or len(signing_key) < 32:
        raise AssessmentPolicyError("evidence signing key must contain at least 256 bits")
    for value, label in ((evidence_id, "evidence_id"), (adapter, "adapter"),
                         (adapter_version, "adapter_version"), (outcome, "outcome"),
                         (provenance, "provenance")):
        if not isinstance(value, str) or not value or len(value) > 256:
            raise AssessmentPolicyError(f"{label} must be a bounded non-empty string")
    for value in (request_fingerprint, response_fingerprint):
        if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value):
            raise AssessmentPolicyError("request and response fingerprints must be SHA-256")
    raw = _evidence_payload(evidence_id=evidence_id, scope_id=scope.scope_id,
        project_id=scope.project_id, technique_id=technique_id, target=normalized,
        observed_at=observed_at, adapter=adapter, adapter_version=adapter_version,
        outcome=outcome, request_fingerprint=request_fingerprint,
        response_fingerprint=response_fingerprint, provenance=provenance)
    digest = hashlib.sha256(raw).hexdigest()
    signature = hmac.new(signing_key, digest.encode(), hashlib.sha256).hexdigest()
    return RuntimeEvidence(evidence_id, scope.scope_id, scope.project_id, technique_id,
        normalized, observed_at, adapter, adapter_version, outcome,
        request_fingerprint, response_fingerprint, provenance, digest, signature)


async def verify_runtime_evidence(evidence: RuntimeEvidence, *, scope: AuthorizedScope,
    signing_key: bytes, replay_store: ReplayStore, maximum_age_seconds: int = 900,
    now: int | None = None) -> dict[str, object]:
    """Independently verify signature, target binding, age, and one-time consumption."""
    current = int(time.time()) if now is None else now
    scope.validate(now=current)
    if evidence.scope_id != scope.scope_id or evidence.project_id != scope.project_id:
        raise AssessmentPolicyError("evidence is not bound to the current project scope")
    if not 0 <= current - evidence.observed_at <= maximum_age_seconds:
        raise AssessmentPolicyError("evidence is stale or has a future timestamp")
    normalized = normalize_target(evidence.target, scope, now=current)
    raw = _evidence_payload(evidence_id=evidence.evidence_id, scope_id=evidence.scope_id,
        project_id=evidence.project_id, technique_id=evidence.technique_id,
        target=normalized, observed_at=evidence.observed_at, adapter=evidence.adapter,
        adapter_version=evidence.adapter_version, outcome=evidence.outcome,
        request_fingerprint=evidence.request_fingerprint,
        response_fingerprint=evidence.response_fingerprint, provenance=evidence.provenance)
    digest = hashlib.sha256(raw).hexdigest()
    expected = hmac.new(signing_key, digest.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(digest, evidence.digest):
        raise AssessmentPolicyError("evidence digest mismatch")
    if not hmac.compare_digest(expected, evidence.signature):
        raise AssessmentPolicyError("evidence signature mismatch")
    if not await replay_store.consume_once("evidence:" + evidence.evidence_id, current + maximum_age_seconds):
        raise AssessmentPolicyError("evidence replay detected")
    return {"verified": True, "evidence_id": evidence.evidence_id,
        "scope_id": scope.scope_id, "project_id": scope.project_id,
        "target": normalized, "technique_id": evidence.technique_id,
        "adapter": evidence.adapter, "outcome": evidence.outcome,
        "raw_secrets_stored": False, "replay_checked": True}
