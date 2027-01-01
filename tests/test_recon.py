from datetime import UTC, datetime, timedelta

import pytest

from zyron_api.policy.scope import (
    AuthorizationDeclaration,
    AuthorizedTarget,
    ScopeSnapshot,
)
from zyron_api.scans import recon


def _scope(*, allow_subdomains: bool = False) -> ScopeSnapshot:
    now = datetime.now(UTC)
    return ScopeSnapshot(
        snapshot_id="scope_recon_test_1234567890",
        owner_id="test-owner",
        created_at=now,
        authorization=AuthorizationDeclaration(
            authorization_ref="AUTH-RECON-TEST",
            authorized_by="test-owner",
            confirmed=True,
            valid_until=now + timedelta(hours=1),
        ),
        targets=(AuthorizedTarget(
            origin="https://example.com",
            allow_subdomains=allow_subdomains,
        ),),
        allowed_test_categories=("recon",),
    )


@pytest.mark.asyncio
async def test_recon_returns_dns_service_fingerprint_and_asset_graph(monkeypatch) -> None:
    async def resolve(host: str) -> tuple[str, ...]:
        return ("93.184.216.34",)

    async def ptr(address: str) -> str | None:
        return "edge.example.net"

    async def request(origin: str, *, method: str, path: str):
        return 200, {"server": "example-http", "content-type": "application/json"}, "93.184.216.34"

    async def dns_records(host: str):
        return {kind: [] for kind in recon.DNS_RECORD_TYPES}

    monkeypatch.setattr(recon, "_query_dns_records", dns_records)
    monkeypatch.setattr(recon, "_resolve", resolve)
    monkeypatch.setattr(recon, "_ptr", ptr)
    monkeypatch.setattr(recon, "_request_headers", request)
    class _Writer:
        def close(self) -> None:
            pass

        async def wait_closed(self) -> None:
            pass

    async def open_connection(*args, **kwargs):
        return None, _Writer()

    monkeypatch.setattr(recon.asyncio, "open_connection", open_connection)
    result = await recon.run_recon("https://example.com", scope_snapshot=_scope())

    assert result["dns"]["a_aaaa"] == ["93.184.216.34"]
    assert result["dns"]["ptr"] == ["edge.example.net"]
    assert result["dns"]["record_types_queried"] == list(recon.DNS_RECORD_TYPES) + ["PTR"]
    assert result["coverage"]["service_ports_checked"] == [443]
    assert result["coverage"]["response_bodies_read"] == 0
    assert result["services"][0]["port"] == 443
    assert result["services"][0]["state"] == "open"
    assert result["technology_fingerprint"]["http_server"] == "example-http"
    assert len(result["endpoints"]) == len(recon.DISCOVERY_PATHS)
    assert result["asset_graph"]["relationships"][0]["relation"] == "resolves_to"


@pytest.mark.asyncio
async def test_recon_does_not_probe_subdomains_without_explicit_permission(monkeypatch) -> None:
    async def resolve(host: str) -> tuple[str, ...]:
        return ("93.184.216.34",)

    async def ptr(address: str) -> None:
        return None

    async def request(origin: str, *, method: str, path: str):
        return 404, {}, "93.184.216.34"

    monkeypatch.setattr(recon, "_resolve", resolve)
    monkeypatch.setattr(recon, "_ptr", ptr)
    monkeypatch.setattr(recon, "_request_headers", request)
    class _Writer:
        def close(self) -> None:
            pass

        async def wait_closed(self) -> None:
            pass

    async def open_connection(*args, **kwargs):
        return None, _Writer()

    monkeypatch.setattr(recon.asyncio, "open_connection", open_connection)
    result = await recon.run_recon("https://example.com", scope_snapshot=_scope())

    assert result["subdomains"] == []
    assert len(result["asset_graph"]["assets"]) == 2


@pytest.mark.asyncio
async def test_recon_rejects_target_outside_immutable_scope() -> None:
    with pytest.raises(ValueError, match="outside the approved scope"):
        await recon.run_recon("https://outside.example", scope_snapshot=_scope())
