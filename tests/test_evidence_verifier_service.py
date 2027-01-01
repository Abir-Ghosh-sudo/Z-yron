from __future__ import annotations

import hashlib
import hmac

from fastapi.testclient import TestClient

from zyron_verifier.main import app
from zyron_api.findings.evidence_collector import (
    has_trusted_verifier_attestation,
)


def _configure(monkeypatch):
    monkeypatch.setenv("ZYRON_EVIDENCE_VERIFIER_ID", "staging-verifier-1")
    monkeypatch.setenv("ZYRON_EVIDENCE_VERIFIER_IDS", "staging-verifier-1")
    monkeypatch.setenv("ZYRON_EVIDENCE_VERIFIER_HMAC_KEY", "h" * 48)
    monkeypatch.setenv("ZYRON_EVIDENCE_VERIFIER_SERVICE_TOKEN", "internal-token")


def test_verifier_requires_authenticated_internal_caller(monkeypatch):
    _configure(monkeypatch)
    with TestClient(app) as client:
        response = client.post("/v1/attest", json={
            "finding_key": "a" * 64, "source_id": "verifier:staging-verifier-1",
            "check_id": "xss-safe-proof", "outcome": "supports",
            "evidence": {"fixture": "safe-control-1"},
        })
    assert response.status_code == 401


def test_verifier_signature_is_accepted_by_api_trust_boundary(monkeypatch):
    _configure(monkeypatch)
    facts = {"fixture": "safe-control-1", "fingerprint": "sha256:abc"}
    finding_key = "a" * 64
    source_id = "verifier:staging-verifier-1"
    check_id = "xss-safe-proof"
    outcome = "supports"
    with TestClient(app) as client:
        response = client.post("/v1/attest", headers={
            "Authorization": "Bearer internal-token",
        }, json={
            "finding_key": finding_key, "source_id": source_id,
            "check_id": check_id, "outcome": outcome, "evidence": facts,
        })
    assert response.status_code == 200
    signed = {**facts, "verifier_attestation": response.json()}
    assert has_trusted_verifier_attestation(
        finding_key=finding_key, source_id=source_id, check_id=check_id,
        outcome=outcome, evidence=signed,
    )


def test_verifier_rejects_secret_bearing_evidence(monkeypatch):
    _configure(monkeypatch)
    with TestClient(app) as client:
        response = client.post("/v1/attest", headers={
            "Authorization": "Bearer internal-token",
        }, json={
            "finding_key": "a" * 64, "source_id": "verifier:staging-verifier-1",
            "check_id": "xss-safe-proof", "outcome": "supports",
            "evidence": {"authorization": "Bearer do-not-store"},
        })
    assert response.status_code == 422
