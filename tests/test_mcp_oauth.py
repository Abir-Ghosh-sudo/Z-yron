from __future__ import annotations

import jwt
import pytest

from zyron_api.agents.oauth import ZYronJWTVerifier


class _Response:
    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict:
        return {"keys": [{"kid": "key-1", "kty": "RSA", "use": "sig", "alg": "RS256"}]}


class _Client:
    def __init__(self, **kwargs) -> None:
        self.kwargs = kwargs

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return None

    async def get(self, url: str):
        assert url == "https://identity.example.test/jwks"
        return _Response()


@pytest.fixture
def oauth_env(monkeypatch) -> None:
    monkeypatch.setenv("ZYRON_OAUTH_ISSUER_URL", "https://identity.example.test/")
    monkeypatch.setenv("ZYRON_OAUTH_JWKS_URL", "https://identity.example.test/jwks")
    monkeypatch.setenv("ZYRON_OAUTH_AUDIENCE", "https://api.example.test/zyron")
    monkeypatch.setenv("ZYRON_OAUTH_ALGORITHMS", "RS256")


@pytest.mark.asyncio
async def test_verifier_accepts_valid_scoped_identity(oauth_env, monkeypatch) -> None:
    monkeypatch.setattr("zyron_api.agents.oauth.httpx.AsyncClient", _Client)
    monkeypatch.setattr(jwt, "get_unverified_header", lambda token: {"alg": "RS256", "kid": "key-1"})

    class _JWK:
        key = object()

    monkeypatch.setattr(jwt.PyJWK, "from_dict", classmethod(lambda cls, data, algorithm=None: _JWK()))
    claims = {
        "iss": "https://identity.example.test/",
        "aud": "https://api.example.test/zyron",
        "sub": "user-123",
        "exp": 2_000_000_000,
        "client_id": "claude-code-client",
        "zyron_agent_id": "claude-code",
        "zyron_connection_id": "00000000-0000-4000-8000-000000000123",
        "scope": "mcp:connect assessments:read",
    }
    monkeypatch.setattr(jwt, "decode", lambda *args, **kwargs: claims)

    result = await ZYronJWTVerifier().verify_token("signed.jwt.token")

    assert result is not None
    assert result.subject == "user-123"
    assert result.client_id == "claude-code-client"
    assert result.resource == "https://api.example.test/zyron"
    assert "assessments:read" in result.scopes
    assert result.claims["zyron_agent_id"] == "claude-code"


@pytest.mark.asyncio
async def test_verifier_rejects_tokens_without_connect_scope(oauth_env, monkeypatch) -> None:
    monkeypatch.setattr("zyron_api.agents.oauth.httpx.AsyncClient", _Client)
    monkeypatch.setattr(jwt, "get_unverified_header", lambda token: {"alg": "RS256", "kid": "key-1"})

    class _JWK:
        key = object()

    monkeypatch.setattr(jwt.PyJWK, "from_dict", classmethod(lambda cls, data, algorithm=None: _JWK()))
    monkeypatch.setattr(jwt, "decode", lambda *args, **kwargs: {
        "iss": "https://identity.example.test/",
        "aud": "https://api.example.test/zyron",
        "sub": "user-123",
        "exp": 2_000_000_000,
        "client_id": "claude-code-client",
        "zyron_agent_id": "claude-code",
        "scope": "assessments:read",
    })

    assert await ZYronJWTVerifier().verify_token("signed.jwt.token") is None


def test_verifier_rejects_unsupported_algorithms(oauth_env, monkeypatch) -> None:
    monkeypatch.setenv("ZYRON_OAUTH_ALGORITHMS", "none,HS256")
    with pytest.raises(RuntimeError, match="RS256 and ES256"):
        ZYronJWTVerifier()
