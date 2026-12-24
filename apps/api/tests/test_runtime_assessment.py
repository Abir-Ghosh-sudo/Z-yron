from __future__ import annotations

import hashlib

import pytest

from zyron_api.security_testing.runtime_assessment import (
    AssessmentPolicyError,
    AuthorizedScope,
    SafeProbe,
    create_runtime_evidence,
    normalize_target,
    verify_runtime_evidence,
)


class MemoryReplayStore:
    def __init__(self) -> None:
        self.keys: set[str] = set()

    async def consume_once(self, key: str, expires_at: int) -> bool:
        if key in self.keys:
            return False
        self.keys.add(key)
        return True


@pytest.fixture
def scope() -> AuthorizedScope:
    return AuthorizedScope(
        scope_id="scope-12345678",
        project_id="project-1234",
        owner_id="owner-1234",
        allowed_hosts=frozenset({"example.test"}),
        expires_at=2_000_000_000,
        allow_subdomains=True,
    )


def test_scope_normalizes_and_allows_authorized_subdomain(scope: AuthorizedScope) -> None:
    assert normalize_target("https://api.example.test/v1", scope, now=1_900_000_000) == (
        "https://api.example.test/v1"
    )


@pytest.mark.parametrize(
    "target",
    [
        "http://example.test/",
        "https://example.test:8443/",
        "https://evil-example.test/",
        "https://example.test@evil.test/",
        "https://example.test/../admin",
    ],
)
def test_scope_rejects_unsafe_or_out_of_scope_targets(
    scope: AuthorizedScope, target: str
) -> None:
    with pytest.raises(AssessmentPolicyError):
        normalize_target(target, scope, now=1_900_000_000)


def test_probe_is_bounded_and_does_not_accept_session_secrets(scope: AuthorizedScope) -> None:
    probe = SafeProbe(40, "GET", "https://example.test/health")
    assert probe.validate(scope, now=1_900_000_000) is probe
    with pytest.raises(AssessmentPolicyError):
        SafeProbe(40, "POST", "https://example.test/").validate(
            scope, now=1_900_000_000
        )
    with pytest.raises(AssessmentPolicyError):
        SafeProbe(
            40,
            "GET",
            "https://example.test/",
            headers=(("Cookie", "session=secret"),),
        ).validate(scope, now=1_900_000_000)


def _evidence(scope: AuthorizedScope):
    return create_runtime_evidence(
        evidence_id="evidence-123",
        scope=scope,
        technique_id=40,
        target="https://example.test/",
        observed_at=1_900_000_000,
        adapter="safe-http-metadata",
        adapter_version="1.0.0",
        outcome="no_issue_observed",
        request_fingerprint=hashlib.sha256(b"request").hexdigest(),
        response_fingerprint=hashlib.sha256(b"response").hexdigest(),
        provenance="staging-fixture",
        signing_key=b"x" * 32,
    )


@pytest.mark.asyncio
async def test_evidence_is_bound_signed_and_replay_protected(scope: AuthorizedScope) -> None:
    evidence = _evidence(scope)
    store = MemoryReplayStore()
    verified = await verify_runtime_evidence(
        evidence,
        scope=scope,
        signing_key=b"x" * 32,
        replay_store=store,
        now=1_900_000_001,
    )
    assert verified["verified"] is True
    assert verified["replay_checked"] is True
    with pytest.raises(AssessmentPolicyError, match="replay"):
        await verify_runtime_evidence(
            evidence,
            scope=scope,
            signing_key=b"x" * 32,
            replay_store=store,
            now=1_900_000_001,
        )


@pytest.mark.asyncio
async def test_evidence_rejects_scope_or_signature_tampering(scope: AuthorizedScope) -> None:
    evidence = _evidence(scope)
    other_scope = AuthorizedScope(
        scope_id="scope-other-123",
        project_id=scope.project_id,
        owner_id=scope.owner_id,
        allowed_hosts=scope.allowed_hosts,
        expires_at=scope.expires_at,
        allow_subdomains=True,
    )
    with pytest.raises(AssessmentPolicyError, match="current project scope"):
        await verify_runtime_evidence(
            evidence,
            scope=other_scope,
            signing_key=b"x" * 32,
            replay_store=MemoryReplayStore(),
            now=1_900_000_001,
        )
    with pytest.raises(AssessmentPolicyError, match="signature"):
        await verify_runtime_evidence(
            evidence,
            scope=scope,
            signing_key=b"y" * 32,
            replay_store=MemoryReplayStore(),
            now=1_900_000_001,
        )
