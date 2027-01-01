from http.server import BaseHTTPRequestHandler

from zyron_api.sandbox.worker_service import _BoundedThreadingHTTPServer, _certificate_common_names, _client_is_allowed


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
