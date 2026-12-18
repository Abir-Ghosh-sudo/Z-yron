"""OAuth 2.1 JWT resource-server verification for remote MCP requests.

Z-yron does not issue OAuth tokens. A configured external authorization server
issues access tokens; this module verifies their signature, issuer, audience,
expiry, scopes, and Z-yron agent identity on every request.
"""
from __future__ import annotations

import asyncio
import os
import time
from typing import Any
from urllib.parse import urlparse
from uuid import UUID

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
        self.issuer = _required_env("ZYRON_OAUTH_ISSUER_URL")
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
            if not parsed.hostname:
                raise OAuthConfigurationError(f"OAuth {name} URL must include a hostname")
            if parsed.scheme != "https" and parsed.hostname not in {"localhost", "127.0.0.1"}:
                raise OAuthConfigurationError(f"OAuth {name} URL must use HTTPS")
        if urlparse(self.issuer).query or urlparse(self.issuer).fragment:
            raise OAuthConfigurationError("OAuth issuer URL must not contain query or fragment")
        self._jwks: list[dict[str, Any]] = []
        self._jwks_expires_at = 0.0
        self._jwks_last_forced_refresh = 0.0
        self._jwks_lock = asyncio.Lock()

    async def _load_jwks(self, *, force: bool = False) -> list[dict[str, Any]]:
        async with self._jwks_lock:
            if not force and self._jwks and time.monotonic() < self._jwks_expires_at:
                return self._jwks
            async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
                response = await client.get(self.jwks_url)
                response.raise_for_status()
                payload = response.json()
            keys = payload.get("keys", []) if isinstance(payload, dict) else []
            if not isinstance(keys, list):
                raise ValueError("OAuth JWKS response has an invalid keys collection")
            self._jwks = [item for item in keys if isinstance(item, dict)]
            self._jwks_expires_at = time.monotonic() + 300
            return self._jwks

    async def verify_token(self, token: str) -> AccessToken | None:
        if not token or len(token) > 16_384:
            return None
        try:
            header = jwt.get_unverified_header(token)
            algorithm = header.get("alg")
            kid = header.get("kid")
            token_type = header.get("typ")
            if (
                algorithm not in self.algorithms
                or token_type not in {"at+jwt", "application/at+jwt"}
                or not isinstance(kid, str)
                or not kid
            ):
                return None

            keys = await self._load_jwks()
            matching = [
                item for item in keys
                if isinstance(item, dict)
                and item.get("kid") == kid
                and item.get("use", "sig") == "sig"
                and item.get("alg", algorithm) == algorithm
            ]
            if not matching and time.monotonic() - self._jwks_last_forced_refresh > 30:
                self._jwks_last_forced_refresh = time.monotonic()
                keys = await self._load_jwks(force=True)
                matching = [
                    item for item in keys
                    if item.get("kid") == kid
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
                options={"require": ["exp", "iat", "jti", "sub", "iss", "aud"]},
                leeway=30,
            )
            subject = claims.get("sub")
            agent_id = claims.get("zyron_agent_id")
            connection_id = claims.get("zyron_connection_id")
            client_id = claims.get("client_id") or claims.get("azp")
            token_id = claims.get("jti")
            raw_scope = claims.get("scope", "")
            scopes = raw_scope.split() if isinstance(raw_scope, str) else []
            if (
                not isinstance(subject, str) or not subject
                or not isinstance(agent_id, str) or not agent_id
                or not isinstance(connection_id, str) or not connection_id
                or not isinstance(client_id, str) or not client_id
                or not isinstance(token_id, str) or not token_id
                or "mcp:connect" not in scopes
            ):
                return None

            try:
                UUID(connection_id)
            except ValueError:
                return None

            return AccessToken(
                token=token,
                client_id=client_id,
                scopes=scopes,
                subject=subject,
                expires_at=int(claims["exp"]),
                resource=self.audience,
                claims=claims,
            )
        except httpx.HTTPError as exc:
            raise RuntimeError("OAuth JWKS endpoint is unavailable") from exc
        except (jwt.PyJWTError, ValueError, TypeError, KeyError):
            return None
