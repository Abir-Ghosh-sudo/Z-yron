from __future__ import annotations

from typing import Any

import pytest
from fastapi import HTTPException
from redis.exceptions import RedisError
from starlette.requests import Request

from zyron_api.auth import rate_limit


def make_request(*, forwarded_for: str | None = None) -> Request:
    headers = []
    if forwarded_for:
        headers.append((b"x-forwarded-for", forwarded_for.encode()))
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/login",
            "headers": headers,
            "client": ("203.0.113.10", 12345),
            "server": ("testserver", 80),
            "scheme": "http",
            "query_string": b"",
        }
    )


class FakeRedis:
    def __init__(self, result: int | Exception) -> None:
        self.result = result
        self.eval_calls: list[tuple[Any, ...]] = []
        self.closed = False

    async def eval(self, *args: Any) -> int:
        self.eval_calls.append(args)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result

    async def aclose(self) -> None:
        self.closed = True


@pytest.mark.asyncio
async def test_rate_limit_uses_atomic_first_request_expiry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = FakeRedis(1)
    monkeypatch.setenv("REDIS_URL", "redis://localhost:6379/0")
    monkeypatch.setattr(rate_limit.Redis, "from_url", lambda *args, **kwargs: client)

    await rate_limit.enforce_auth_rate_limit(make_request())

    script, key_count, key, window = client.eval_calls[0]
    assert key_count == 1
    assert key.startswith("zyron:auth-rate:")
    assert window == rate_limit.WINDOW_SECONDS
    assert 'if count == 1 then' in script
    assert client.closed


@pytest.mark.asyncio
async def test_rate_limit_rejects_requests_over_limit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = FakeRedis(11)
    monkeypatch.setenv("REDIS_URL", "redis://localhost:6379/0")
    monkeypatch.setattr(rate_limit.Redis, "from_url", lambda *args, **kwargs: client)

    with pytest.raises(HTTPException) as exc:
        await rate_limit.enforce_auth_rate_limit(make_request(), limit=10)

    assert exc.value.status_code == 429
    assert exc.value.headers == {"Retry-After": "60"}
    assert client.closed


@pytest.mark.asyncio
async def test_rate_limit_fails_closed_when_redis_is_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = FakeRedis(RedisError("connection failed"))
    monkeypatch.setenv("REDIS_URL", "redis://localhost:6379/0")
    monkeypatch.setattr(rate_limit.Redis, "from_url", lambda *args, **kwargs: client)

    with pytest.raises(HTTPException) as exc:
        await rate_limit.enforce_auth_rate_limit(make_request())

    assert exc.value.status_code == 503
    assert client.closed


@pytest.mark.asyncio
async def test_rate_limit_requires_redis_configuration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("REDIS_URL", raising=False)

    with pytest.raises(HTTPException) as exc:
        await rate_limit.enforce_auth_rate_limit(make_request())

    assert exc.value.status_code == 503


def test_client_key_ignores_untrusted_forwarded_for_header() -> None:
    direct = rate_limit._client_key(make_request())
    spoofed = rate_limit._client_key(make_request(forwarded_for="198.51.100.25"))

    assert direct == spoofed
