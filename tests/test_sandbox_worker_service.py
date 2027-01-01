from http.server import BaseHTTPRequestHandler

from zyron_api.sandbox import worker_service
from zyron_api.sandbox.worker_service import _BoundedThreadingHTTPServer, _certificate_common_names, _client_is_allowed
import pytest


def test_worker_extracts_exact_peer_certificate_common_names():
    certificate = {"subject": ((('countryName', 'IN'),), (('commonName', 'zyron-api-prod'),))}
    assert _certificate_common_names(certificate) == frozenset({"zyron-api-prod"})
    assert _client_is_allowed(certificate, frozenset({"zyron-api-prod"}))
    assert not _client_is_allowed(certificate, frozenset({"other-client"}))
    assert not _client_is_allowed(certificate, frozenset())


def test_worker_rejects_missing_or_untrusted_certificate_names():
    assert _certificate_common_names({}) == frozenset()
    assert not _client_is_allowed({}, frozenset({"zyron-api-prod"}))


def test_worker_connection_pool_is_bounded():
    server = _BoundedThreadingHTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler, frozenset({"zyron-api-prod"}))
    try:
        assert server.daemon_threads is True
        assert server.block_on_close is True
        assert server._connection_slots.acquire(blocking=False)
        server._connection_slots.release()
    finally:
        server.server_close()


def test_persistent_job_ledger_rejects_replay_and_allows_expired_lease(tmp_path, monkeypatch):
    monkeypatch.setenv("ZYRON_SANDBOX_JOB_DB", str(tmp_path / "jobs.sqlite3"))
    job_id = "00000000-0000-0000-0000-000000000001"
    assert worker_service._claim_persistent_job(job_id) is True
    assert worker_service._claim_persistent_job(job_id) is False
    worker_service._complete_persistent_job(job_id)
    assert worker_service._claim_persistent_job(job_id) is False
    with worker_service._job_db() as db:
        db.execute("UPDATE sandbox_jobs SET status='running', lease_until=1 WHERE job_id=?", (job_id,))
    assert worker_service._claim_persistent_job(job_id) is True


def test_worker_requires_allowlisted_digest_and_valid_ed25519_provenance(tmp_path, monkeypatch):
    import base64
    import json
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    image = "registry.example/scanner@sha256:" + "a" * 64
    private_key = Ed25519PrivateKey.generate()
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    signature = base64.b64encode(private_key.sign(image.encode("ascii"))).decode("ascii")
    manifest = tmp_path / "signatures.json"
    manifest.write_text(json.dumps({image: signature}), encoding="utf-8")
    public_key = tmp_path / "image.pub"
    public_key.write_bytes(public_pem)
    monkeypatch.setenv("ZYRON_SANDBOX_ALLOWED_IMAGES", image)
    monkeypatch.setenv("ZYRON_SANDBOX_IMAGE_SIGNATURES", str(manifest))
    monkeypatch.setenv("ZYRON_SANDBOX_IMAGE_PUBLIC_KEY", str(public_key))

    worker_service._validate_image_provenance(image)
    with pytest.raises(ValueError, match="allowlisted"):
        worker_service._validate_image_provenance("registry.example/other@sha256:" + "b" * 64)
    manifest.write_text(json.dumps({image: base64.b64encode(b"bad").decode("ascii")}), encoding="utf-8")
    with pytest.raises(ValueError, match="signature_invalid"):
        worker_service._validate_image_provenance(image)



def test_worker_recovery_releases_interrupted_jobs(tmp_path, monkeypatch):
    monkeypatch.setenv("ZYRON_SANDBOX_JOB_DB", str(tmp_path / "jobs.sqlite3"))
    job_id = "00000000-0000-0000-0000-000000000002"
    assert worker_service._claim_persistent_job(job_id) is True
    assert worker_service._recover_interrupted_jobs() == 1
    assert worker_service._claim_persistent_job(job_id) is True
