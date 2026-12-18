from __future__ import annotations

import json

from cryptography.hazmat.primitives.asymmetric import rsa

import jwt
import pytest

from zyron_api.agents.oauth import ZYronJWTVerifier


class _Response:
    def __init__(self, jwks: dict) -> None:
        self._jwks = jwks

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict:
        return self._jwks


class _Client:
    jwks: dict = {}

    def __init__(self, **kwargs) -> None:
        self.kwargs = kwargs

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return None

    async def get(self, url: str):
        assert url == "https://identity.example.test/jwks"
        return _Response(self.jwks)


@pytest.fixture
def oauth_env(monkeypatch) -> None:
    monkeypatch.setenv("ZYRON_OAUTH_ISSUER_URL", "https://identity.example.test/")
    monkeypatch.setenv("ZYRON_OAUTH_JWKS_URL", "https://identity.example.test/jwks")
    monkeypatch.setenv("ZYRON_OAUTH_AUDIENCE", "https://api.example.test/zyron")
    monkeypatch.setenv("ZYRON_OAUTH_ALGORITHMS", "RS256")


def _signed_token(*, scope: str) -> str:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(private_key.public_key()))
    public_jwk.update({"kid": "key-1", "use": "sig", "alg": "RS256"})
    _Client.jwks = {"keys": [public_jwk]}
    claims = {
        "iss": "https://identity.example.test/",
        "aud": "https://api.example.test/zyron",
        "sub": "user-123",
        "exp": 2_000_000_000,
        "iat": 1_700_000_000,
        "jti": "token-unique-123",
        "client_id": "claude-code-client",
        "zyron_agent_id": "claude-code",
        "zyron_connection_id": "00000000-0000-4000-8000-000000000123",
        "scope": scope,
    }
    return jwt.encode(claims, private_key, algorithm="RS256", headers={"kid": "key-1", "typ": "at+jwt"})


@pytest.mark.asyncio
async def test_verifier_accepts_valid_scoped_identity(oauth_env, monkeypatch) -> None:
    monkeypatch.setattr("zyron_api.agents.oauth.httpx.AsyncClient", _Client)
    result = await ZYronJWTVerifier().verify_token(_signed_token(scope="mcp:connect assessments:read"))

    assert result is not None
    assert result.subject == "user-123"
    assert result.client_id == "claude-code-client"
    assert result.resource == "https://api.example.test/zyron"
    assert "assessments:read" in result.scopes
    assert result.claims["zyron_agent_id"] == "claude-code"


@pytest.mark.asyncio
async def test_verifier_rejects_tokens_without_connect_scope(oauth_env, monkeypatch) -> None:
    monkeypatch.setattr("zyron_api.agents.oauth.httpx.AsyncClient", _Client)
    token = _signed_token(scope="assessments:read")
    assert await ZYronJWTVerifier().verify_token(token) is None


@pytest.mark.asyncio
async def test_verifier_rejects_wrong_audience(oauth_env, monkeypatch) -> None:
    monkeypatch.setattr("zyron_api.agents.oauth.httpx.AsyncClient", _Client)
    token = _signed_token(scope="mcp:connect")
    monkeypatch.setenv("ZYRON_OAUTH_AUDIENCE", "https://another.example.test")
    assert await ZYronJWTVerifier().verify_token(token) is None


def test_verifier_rejects_unsupported_algorithms(oauth_env, monkeypatch) -> None:
    monkeypatch.setenv("ZYRON_OAUTH_ALGORITHMS", "none,HS256")
    with pytest.raises(RuntimeError, match="RS256 and ES256"):
        ZYronJWTVerifier()
