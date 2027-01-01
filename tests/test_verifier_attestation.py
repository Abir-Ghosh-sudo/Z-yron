from __future__ import annotations

import hashlib
import hmac
import json

from zyron_api.findings.evidence_collector import (
    finding_identity,
    has_trusted_verifier_attestation,
    verifier_attestation_message,
)


def _signed_evidence(monkeypatch):
    secret = "integration-only-secret-material-at-least-32-bytes"
    monkeypatch.setenv("ZYRON_EVIDENCE_VERIFIER_HMAC_KEY", secret)
    monkeypatch.setenv("ZYRON_EVIDENCE_VERIFIER_IDS", "isolated-verifier-1")
    category, target, title = "xss", "https://staging.example.test", "Reflected canary"
    finding_key = finding_identity(category=category, target=target, title=title)
    facts = {"canary": "canary-17", "sink_fingerprint": "sha256:abc", "reproduced": True}
    message = verifier_attestation_message(
        finding_key=finding_key, source_id="verifier:isolated-verifier-1",
        check_id="xss-canary", outcome="supports", evidence=facts,
    )
    signature = hmac.new(secret.encode(), message, hashlib.sha256).hexdigest()
    return finding_key, facts, {
        **facts,
        "verifier_attestation": {
            "verifier_id": "isolated-verifier-1", "signature": signature,
        },
    }


def test_trusted_attestation_authenticates_exact_finding_and_evidence(monkeypatch):
    key, facts, evidence = _signed_evidence(monkeypatch)
    assert has_trusted_verifier_attestation(
        finding_key=key, source_id="verifier:isolated-verifier-1",
        check_id="xss-canary", outcome="supports", evidence=evidence,
    )


def test_untrusted_boolean_or_unknown_verifier_never_confirms(monkeypatch):
    monkeypatch.setenv("ZYRON_EVIDENCE_VERIFIER_HMAC_KEY", "x" * 48)
    monkeypatch.setenv("ZYRON_EVIDENCE_VERIFIER_IDS", "trusted-verifier")
    key = finding_identity(category="xss", target="https://staging.example.test", title="Reflected canary")
    assert not has_trusted_verifier_attestation(
        finding_key=key, source_id="agent:attacker", check_id="xss-canary",
        outcome="supports", evidence={"independently_verified": True},
    )
    assert not has_trusted_verifier_attestation(
        finding_key=key, source_id="agent:attacker", check_id="xss-canary",
        outcome="supports", evidence={
            "verifier_attestation": {"verifier_id": "unknown", "signature": "0" * 64},
        },
    )


def test_attestation_cannot_be_replayed_for_changed_evidence_or_target(monkeypatch):
    key, facts, evidence = _signed_evidence(monkeypatch)
    changed = {**evidence, "canary": "different"}
    assert not has_trusted_verifier_attestation(
        finding_key=key, source_id="verifier:isolated-verifier-1",
        check_id="xss-canary", outcome="supports", evidence=changed,
    )
    other_key = finding_identity(
        category="xss", target="https://other.example.test", title="Reflected canary",
    )
    assert not has_trusted_verifier_attestation(
        finding_key=other_key, source_id="verifier:isolated-verifier-1",
        check_id="xss-canary", outcome="supports", evidence=evidence,
    )
