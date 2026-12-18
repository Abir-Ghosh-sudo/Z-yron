"""OAuth 2.1 JWT resource-server verification for remote MCP requests.

Z-yron does not issue OAuth tokens. A configured external authorization server
issues access tokens; this module verifies their signature, issuer, audience,
expiry, scopes, and Z-yron agent identity on every request.
"""
from __future__ import annotations

import os
from typing import Any
from urllib.parse import urlparse

import httpx
import jwt
from mcp.server.auth.provider import AccessToken, TokenVerifier


class OAuthConfigurationError(RuntimeError):
    """Raised when required resource-server configuration is missing or unsafe."""


def _required_env(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise OAuthConfigurationError(f"{name} is required for OAuth MCP authentication")
    return value


class ZYronJWTVerifier(TokenVerifier):
    """Verify JWT access tokens against a pinned issuer and JWKS endpoint."""

    def __init__(self) -> None:
        self.issuer = _required_env("ZYRON_OAUTH_ISSUER_URL").rstrip("/")
        self.jwks_url = _required_env("ZYRON_OAUTH_JWKS_URL")
        self.audience = _required_env("ZYRON_OAUTH_AUDIENCE")
        self.algorithms = [
            item.strip()
            for item in os.getenv("ZYRON_OAUTH_ALGORITHMS", "RS256").split(",")
            if item.strip()
        ]
        if not self.algorithms or any(item not in {"RS256", "ES256"} for item in self.algorithms):
            raise OAuthConfigurationError("ZYRON_OAUTH_ALGORITHMS supports RS256 and ES256 only")
        for name, value in (("issuer", self.issuer), ("JWKS", self.jwks_url)):
            parsed = urlparse(value)
            if parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1"}:
                raise OAuthConfigurationError(f"OAuth {name} URL must use HTTPS")
        if urlparse(self.issuer).query or urlparse(self.issuer).fragment:
            raise OAuthConfigurationError("OAuth issuer URL must not contain query or fragment")

    async def verify_token(self, token: str) -> AccessToken | None:
        if not token or len(token) > 16_384:
            return None
        try:
            header = jwt.get_unverified_header(token)
            algorithm = header.get("alg")
            kid = header.get("kid")
            if algorithm not in self.algorithms or not isinstance(kid, str) or not kid:
                return None

            async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
                response = await client.get(self.jwks_url)
                response.raise_for_status()
                jwks = response.json()

            keys = jwks.get("keys", []) if isinstance(jwks, dict) else []
            matching = [
                item for item in keys
                if isinstance(item, dict)
                and item.get("kid") == kid
                and item.get("use", "sig") == "sig"
                and item.get("alg", algorithm) == algorithm
            ]
            if len(matching) != 1:
                return None

            signing_key = jwt.PyJWK.from_dict(matching[0], algorithm=algorithm).key
            claims: dict[str, Any] = jwt.decode(
                token,
                signing_key,
                algorithms=[algorithm],
                issuer=self.issuer,
                audience=self.audience,
                options={"require": ["exp", "sub", "iss", "aud"]},
                leeway=30,
            )
            subject = claims.get("sub")
            agent_id = claims.get("zyron_agent_id")
            client_id = claims.get("client_id") or claims.get("azp")
            raw_scope = claims.get("scope", "")
            scopes = raw_scope.split() if isinstance(raw_scope, str) else []
            if (
                not isinstance(subject, str) or not subject
                or not isinstance(agent_id, str) or not agent_id
                or not isinstance(client_id, str) or not client_id
                or "mcp:connect" not in scopes
            ):
                return None

            return AccessToken(
                token=token,
                client_id=client_id,
                scopes=scopes,
                subject=subject,
                resource=self.audience,
                claims=claims,
            )
        except (jwt.PyJWTError, httpx.HTTPError, ValueError, TypeError, KeyError):
            return None
