from __future__ import annotations

import pytest

from zyron_api.scans import recon


@pytest.mark.asyncio
async def test_dns_record_query_collects_supported_public_metadata(monkeypatch) -> None:
    class _Answer(list):
        @property
        def rrset(self):
            return self

    class _Resolver:
        def __init__(self, *, configure: bool = True):
            self.timeout = 0
            self.lifetime = 0

        async def resolve(self, hostname, record_type, **kwargs):
            values = {
                "A": ["93.184.216.34"],
                "AAAA": ["2606:2800:220:1:248:1893:25c8:1946"],
                "CNAME": ["edge.example.net."],
                "MX": ["10 mail.example.net."],
                "NS": ["ns1.example.net."],
                "TXT": ['"v=spf1 -all"'],
                "SOA": ["ns1.example.net. hostmaster.example.net. 1 2 3 4 5"],
                "CAA": ["0 issue \"letsencrypt.org\""],
            }
            return _Answer(values[record_type])

    monkeypatch.setattr(recon.dns.asyncresolver, "Resolver", _Resolver)
    result = await recon._query_dns_records("example.com")

    assert result["A"] == ["93.184.216.34"]
    assert result["AAAA"] == ["2606:2800:220:1:248:1893:25c8:1946"]
    assert result["CNAME"] == ["edge.example.net."]
    assert result["MX"] == ["10 mail.example.net."]
    assert result["TXT"] == ['"v=spf1 -all"']
    assert set(result) == set(recon.DNS_RECORD_TYPES)


@pytest.mark.asyncio
async def test_dns_query_failure_is_reported_as_empty_record_set(monkeypatch) -> None:
    class _Resolver:
        def __init__(self, *, configure: bool = True):
            self.timeout = 0
            self.lifetime = 0

        async def resolve(self, hostname, record_type, **kwargs):
            raise recon.dns.exception.Timeout

    monkeypatch.setattr(recon.dns.asyncresolver, "Resolver", _Resolver)
    result = await recon._query_dns_records("example.com")

    assert all(result[kind] == [] for kind in recon.DNS_RECORD_TYPES)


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

    result = await recon.run_recon(
        "https://example.com", scope_snapshot=scope,
    )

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
