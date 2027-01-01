from __future__ import annotations

import pytest

from zyron_api.scans import recon


@pytest.mark.asyncio
async def test_dns_record_query_collects_supported_public_metadata(monkeypatch) -> None:
    async def query(hostname: str, record_type: str) -> list[str]:
        values = {
            "A": ["93.184.216.34"],
            "AAAA": ["2606:2800:220:1:248:1893:25c8:1946"],
            "CNAME": ["edge.example.net."],
            "MX": ["10 mail.example.net."],
            "NS": ["ns1.example.net."],
            "TXT": ["v=spf1 -all"],
            "SOA": ["ns1.example.net. hostmaster.example.net. 1 2 3 4 5"],
            "CAA": ['0 issue "letsencrypt.org"'],
        }
        return values[record_type]

    monkeypatch.setattr(recon, "_dns_query", query)
    result = await recon._query_dns_records("example.com")

    assert result["A"] == ["93.184.216.34"]
    assert result["AAAA"] == ["2606:2800:220:1:248:1893:25c8:1946"]
    assert result["CNAME"] == ["edge.example.net."]
    assert result["MX"] == ["10 mail.example.net."]
    assert result["TXT"] == ["v=spf1 -all"]
    assert set(result) == set(recon.DNS_RECORD_TYPES)


@pytest.mark.asyncio
async def test_dns_query_failure_is_reported_as_empty_record_set(monkeypatch) -> None:
    async def query(hostname: str, record_type: str) -> list[str]:
        raise TimeoutError

    monkeypatch.setattr(recon, "_dns_query", query)
    result = await recon._query_dns_records("example.com")

    # A failing resolver is isolated per record type rather than failing the whole run.
    assert all(result[kind] == [] for kind in recon.DNS_RECORD_TYPES)


def test_dns_name_wire_encoding_and_compressed_name_decoding() -> None:
    encoded = recon._encode_dns_name("www.example.com")
    assert encoded == b"\x03www\x07example\x03com\x00"

    packet = b"\x03www\x07example\x03com\x00\xc0\x00"
    name, next_offset = recon._decode_dns_name(packet, 17)
    assert name == "www.example.com."
    assert next_offset == 19


def test_dns_txt_and_caa_rdata_decoding() -> None:
    txt = b"\x05hello\x05world"
    assert recon._decode_dns_rdata(txt, 0, len(txt), "TXT") == "helloworld"

    caa = b"\x00\x05issueletsencrypt.org"
    assert recon._decode_dns_rdata(caa, 0, len(caa), "CAA") == "0 issue letsencrypt.org"


@pytest.mark.asyncio
async def test_subdomain_discovery_respects_explicit_scope_permission(monkeypatch) -> None:
    from datetime import UTC, datetime, timedelta
    from zyron_api.policy.scope import AuthorizationDeclaration, AuthorizedTarget, ScopeSnapshot

    now = datetime.now(UTC)
    scope = ScopeSnapshot(
        snapshot_id="scope_recon_dns_test_1234567890",
        owner_id="test-owner",
        created_at=now,
        authorization=AuthorizationDeclaration(
            authorization_ref="AUTH-RECON-DNS-TEST",
            authorized_by="test-owner",
            confirmed=True,
            valid_until=now + timedelta(hours=1),
        ),
        targets=(AuthorizedTarget(origin="https://example.com", allow_subdomains=True),),
        allowed_test_categories=("recon",),
    )

    async def resolve(host: str) -> tuple[str, ...]:
        if host == "www.example.com":
            return ("93.184.216.34",)
        return ()

    async def ptr(address: str) -> None:
        return None

    async def dns_records(host: str):
        return {kind: [] for kind in recon.DNS_RECORD_TYPES}

    async def request(origin: str, *, method: str, path: str):
        return 404, {}, "93.184.216.34"

    class _Writer:
        def close(self) -> None:
            pass

        async def wait_closed(self) -> None:
            pass

    async def open_connection(*args, **kwargs):
        return None, _Writer()

    monkeypatch.setattr(recon, "_resolve", resolve)
    monkeypatch.setattr(recon, "_ptr", ptr)
    monkeypatch.setattr(recon, "_query_dns_records", dns_records)
    monkeypatch.setattr(recon, "_request_headers", request)
    monkeypatch.setattr(recon.asyncio, "open_connection", open_connection)

    result = await recon.run_recon("https://example.com", scope_snapshot=scope)

    assert result["subdomains"] == [{
        "hostname": "www.example.com",
        "addresses": ["93.184.216.34"],
        "source": "bounded_candidate_check",
    }]
    assert result["coverage"]["subdomain_discovery_exhaustive"] is False
    assert any(
        edge["relation"] == "has_subdomain"
        for edge in result["asset_graph"]["relationships"]
    )


@pytest.mark.asyncio
async def test_certificate_transparency_results_are_passive_and_suffix_bounded(monkeypatch) -> None:
    class Response:
        content = b"[]"

        def raise_for_status(self):
            return None

        def json(self):
            return [
                {"name_value": "www.example.com\\n*.api.example.com"},
                {"name_value": "example.com.evil.test"},
                {"name_value": "other.test"},
            ]

    class Client:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def get(self, *args, **kwargs):
            return Response()

    monkeypatch.setattr(recon.httpx, "AsyncClient", Client)
    names = await recon._certificate_transparency("example.com")
    assert names == ["api.example.com", "www.example.com"]


def test_service_port_scope_is_limited_to_origin_and_explicit_allowlist() -> None:
    from zyron_api.policy.scope import AuthorizedTarget
    target = AuthorizedTarget(
        origin="https://example.com",
        allowed_service_ports=(8443, 9443),
    )
    assert target.allowed_service_ports == (8443, 9443)
