from __future__ import annotations

from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from unittest.mock import AsyncMock, Mock

import pytest

from zyron_api.policy.scope import AuthorizationDeclaration, AuthorizedTarget, ScopeSnapshot
from zyron_api.scans import safe_http_dast


def authorized_scope() -> ScopeSnapshot:
    return ScopeSnapshot(
        snapshot_id="safe-dast-scope",
        owner_id="owner-1",
        created_at=datetime.now(UTC),
        authorization=AuthorizationDeclaration(
            authorization_ref="authorization-1",
            authorized_by="owner-1",
            confirmed=True,
            valid_until=datetime.now(UTC) + timedelta(hours=1),
        ),
        targets=(AuthorizedTarget(origin="https://staging.example.test"),),
        allowed_test_categories=("dast",),
    )


@pytest.mark.asyncio
async def test_safe_dast_detects_reflected_cors_and_public_api_schema(monkeypatch):
    responses = [
        (204, {
            "access-control-allow-origin": safe_http_dast.PROBE_ORIGIN,
            "access-control-allow-credentials": "true",
            "access-control-allow-methods": "GET, OPTIONS",
        }, "93.184.216.34"),
        (200, {"content-type": "application/json"}, "93.184.216.34"),
        (404, {"content-type": "text/html"}, "93.184.216.34"),
    ]
    request = AsyncMock(side_effect=responses)
    monkeypatch.setattr(safe_http_dast, "_request_headers", request)
    monkeypatch.setattr(safe_http_dast.asyncio, "sleep", AsyncMock())

    result = await safe_http_dast.assess_safe_http_dast(
        "https://staging.example.test", scope_snapshot=authorized_scope(),
        request_rate_per_minute=30,
    )

    assert result["issues"] == ["cors-origin-reflection-with-credentials", "public-api-schema"]
    assert result["requests_sent"] == 3
    assert result["redirects_followed"] == 0
    assert result["response_bodies_read"] == 0
    assert [call.kwargs["method"] for call in request.await_args_list] == [
        "OPTIONS", "GET", "GET",
    ]
    assert [call.kwargs["path"] for call in request.await_args_list] == [
        "/", "/openapi.json", "/swagger.json",
    ]
    assert request.await_args_list[0].kwargs["extra_headers"][0] == (
        "Origin", safe_http_dast.PROBE_ORIGIN,
    )


@pytest.mark.asyncio
async def test_safe_dast_does_not_flag_non_reflective_cors_or_missing_schema(monkeypatch):
    request = AsyncMock(side_effect=[
        (204, {"access-control-allow-origin": "https://app.example.test"}, "93.184.216.34"),
        (404, {"content-type": "text/html"}, "93.184.216.34"),
        (404, {"content-type": "text/html"}, "93.184.216.34"),
    ])
    monkeypatch.setattr(safe_http_dast, "_request_headers", request)
    monkeypatch.setattr(safe_http_dast.asyncio, "sleep", AsyncMock())

    result = await safe_http_dast.assess_safe_http_dast(
        "https://staging.example.test", scope_snapshot=authorized_scope(),
        request_rate_per_minute=120,
    )

    assert result["issues"] == []


@pytest.mark.asyncio
async def test_safe_dast_rejects_out_of_policy_request_rate():
    with pytest.raises(ValueError, match="Request rate"):
        await safe_http_dast.assess_safe_http_dast(
            "https://staging.example.test", scope_snapshot=authorized_scope(),
            request_rate_per_minute=0,
        )


@pytest.mark.asyncio
async def test_safe_dast_transport_never_follows_redirects_or_reads_body(monkeypatch):
    class Writer:
        def __init__(self):
            self.data = b""
            self.closed = False

        def write(self, data):
            self.data += data

        async def drain(self):
            return None

        def close(self):
            self.closed = True

        async def wait_closed(self):
            return None

    class Reader:
        async def readuntil(self, separator):
            return (
                b"HTTP/1.1 302 Found\r\n"
                b"Location: https://outside.invalid/\r\n"
                b"Content-Length: 1000\r\n\r\n"
            )

    writer = Writer()
    monkeypatch.setattr(
        safe_http_dast, "_resolve_public",
        AsyncMock(return_value=(ip_address("93.184.216.34"),)),
    )
    monkeypatch.setattr(
        safe_http_dast.asyncio, "open_connection",
        AsyncMock(return_value=(Reader(), writer)),
    )

    status, headers, address = await safe_http_dast._request_headers(
        "https://staging.example.test", method="GET", path="/openapi.json",
    )

    assert status == 302
    assert headers["location"] == "https://outside.invalid/"
    assert address == "93.184.216.34"
    assert b"GET /openapi.json HTTP/1.1" in writer.data
    assert writer.closed


@pytest.mark.asyncio
async def test_safe_dast_does_not_flag_origin_reflection_without_credentials(monkeypatch):
    request = AsyncMock(side_effect=[
        (204, {
            "access-control-allow-origin": safe_http_dast.PROBE_ORIGIN,
            "access-control-allow-methods": "GET",
        }, "93.184.216.34"),
        (404, {"content-type": "text/html"}, "93.184.216.34"),
        (404, {"content-type": "text/html"}, "93.184.216.34"),
    ])
    monkeypatch.setattr(safe_http_dast, "_request_headers", request)
    monkeypatch.setattr(safe_http_dast.asyncio, "sleep", AsyncMock())

    result = await safe_http_dast.assess_safe_http_dast(
        "https://staging.example.test", scope_snapshot=authorized_scope(),
        request_rate_per_minute=120,
    )

    assert result["issues"] == []


@pytest.mark.asyncio
async def test_safe_dast_rechecks_scope_before_each_network_request(monkeypatch):
    request = AsyncMock(side_effect=[
        (204, {}, "93.184.216.34"),
        (404, {}, "93.184.216.34"),
        (404, {}, "93.184.216.34"),
    ])
    scope_check = Mock()
    monkeypatch.setattr(safe_http_dast, "_request_headers", request)
    monkeypatch.setattr(safe_http_dast, "enforce_scope", scope_check)
    monkeypatch.setattr(safe_http_dast.asyncio, "sleep", AsyncMock())

    await safe_http_dast.assess_safe_http_dast(
        "https://staging.example.test", scope_snapshot=authorized_scope(),
        request_rate_per_minute=120,
    )

    assert scope_check.call_count == 3


@pytest.mark.asyncio
async def test_safe_transport_allows_only_explicit_read_only_discovery_paths(monkeypatch):
    monkeypatch.setattr(
        safe_http_dast, "_resolve_public",
        AsyncMock(return_value=(ip_address("93.184.216.34"),)),
    )

    class Reader:
        async def readuntil(self, separator):
            return b"HTTP/1.1 200 OK\\r\\nContent-Length: 0\\r\\n\\r\\n"

    class Writer:
        def write(self, data):
            self.data = data

        async def drain(self):
            return None

        def close(self):
            pass

        async def wait_closed(self):
            return None

    async def connect(**kwargs):
        return Reader(), Writer()

    monkeypatch.setattr(safe_http_dast.asyncio, "open_connection", connect)
    for path in safe_http_dast.SAFE_DISCOVERY_PATHS:
        status, _, _ = await safe_http_dast._request_headers(
            "https://staging.example.test", method="GET", path=path,
        )
        assert status == 200

    with pytest.raises(ValueError, match="Unsupported safe assessment request"):
        await safe_http_dast._request_headers(
            "https://staging.example.test", method="GET", path="/admin/delete",
        )
