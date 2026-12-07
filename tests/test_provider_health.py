import asyncio

from zyron_api.providers.health import PROVIDERS, _check_provider


class FakeResponse:
    def __init__(self, status_code: int) -> None:
        self.status_code = status_code


class FakeClient:
    def __init__(self, status_code: int = 200) -> None:
        self.status_code = status_code
        self.calls: list[tuple[str, dict[str, str]]] = []

    async def get(self, url: str, headers: dict[str, str]) -> FakeResponse:
        self.calls.append((url, headers))
        return FakeResponse(self.status_code)


def test_unconfigured_provider_does_not_make_request(monkeypatch) -> None:
    spec = next(item for item in PROVIDERS if item.name == "openrouter")
    monkeypatch.delenv(spec.key_env, raising=False)
    client = FakeClient()

    result = asyncio.run(_check_provider(client, spec))

    assert result["status"] == "not_configured"
    assert client.calls == []


def test_configured_provider_uses_bearer_header_and_sanitizes_result(monkeypatch) -> None:
    spec = next(item for item in PROVIDERS if item.name == "openrouter")
    monkeypatch.setenv(spec.key_env, "test-secret-that-must-not-leak")
    monkeypatch.setenv(spec.base_url_env, spec.default_base_url)
    client = FakeClient(status_code=200)

    result = asyncio.run(_check_provider(client, spec))

    assert result["status"] == "healthy"
    assert client.calls[0][1]["Authorization"] == "Bearer test-secret-that-must-not-leak"
    assert "test-secret-that-must-not-leak" not in repr(result)
    assert "url" not in result
    assert "body" not in result


def test_rate_limit_is_reported_as_degraded(monkeypatch) -> None:
    spec = next(item for item in PROVIDERS if item.name == "openrouter")
    monkeypatch.setenv(spec.key_env, "test-token")
    client = FakeClient(status_code=429)

    result = asyncio.run(_check_provider(client, spec))

    assert result["status"] == "degraded"
    assert result["http_status"] == 429


def test_cloudflare_requires_account_id_and_token(monkeypatch) -> None:
    spec = next(item for item in PROVIDERS if item.name == "cloudflare_workers_ai")
    monkeypatch.setenv(spec.key_env, "test-token")
    monkeypatch.delenv(spec.account_env or "", raising=False)
    client = FakeClient()

    result = asyncio.run(_check_provider(client, spec))

    assert result["status"] == "not_configured"
    assert client.calls == []
