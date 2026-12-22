"""JWT access tokens and Argon2 password hashing."""
from __future__ import annotations

import os
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import jwt
from pwdlib import PasswordHash

from zyron_api.auth.rbac import Role

_password_hash = PasswordHash.recommended()
# A fixed dummy hash keeps unknown/inactive-account login attempts on the same
# expensive password-verification path as known accounts.
_DUMMY_PASSWORD_HASH = _password_hash.hash("zyron-invalid-account-dummy-password")
ALGORITHM = "HS256"
ISSUER = "zyron-api"
AUDIENCE = "zyron-client"
ACCESS_TOKEN_TTL_MINUTES = 15


class AuthenticationError(ValueError):
    """Raised when credentials or token validation fail."""


def _signing_key() -> str:
    key = os.getenv("ZYRON_SECRET_KEY", "")
    if len(key.encode("utf-8")) < 32:
        raise RuntimeError("ZYRON_SECRET_KEY must contain at least 32 bytes")
    return key


def hash_password(password: str) -> str:
    """Hash a password using the recommended Argon2id configuration."""
    if len(password) < 12:
        raise ValueError("Password must contain at least 12 characters")
    if len(password) > 1024:
        raise ValueError("Password is too long")
    return _password_hash.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a password without exposing hash implementation details."""
    if not password or not password_hash:
        return False
    try:
        return _password_hash.verify(password, password_hash)
    except (ValueError, TypeError):
        return False


def burn_password_verification(password: str) -> None:
    """Perform a dummy Argon2 verification to reduce account-enumeration timing."""
    candidate = password[:1024] if password else "invalid-empty-password"
    verify_password(candidate, _DUMMY_PASSWORD_HASH)


def create_access_token(
    *,
    user_id: str,
    role: Role,
    expires_in: timedelta = timedelta(minutes=ACCESS_TOKEN_TTL_MINUTES),
    now: datetime | None = None,
) -> str:
    """Create a signed, short-lived access token."""
    if not user_id.strip() or len(user_id) > 200:
        raise ValueError("user_id must be non-empty and at most 200 characters")
    if expires_in <= timedelta(0) or expires_in > timedelta(minutes=60):
        raise ValueError("Access token lifetime must be between 1 second and 60 minutes")
    issued_at = (now or datetime.now(UTC)).astimezone(UTC)
    claims = {
        "sub": user_id,
        "role": role.value,
        "token_use": "access",
        "iss": ISSUER,
        "aud": AUDIENCE,
        "iat": issued_at,
        "nbf": issued_at,
        "exp": issued_at + expires_in,
        "jti": str(uuid4()),
    }
    return jwt.encode(claims, _signing_key(), algorithm=ALGORITHM)


def decode_access_token(token: str) -> dict[str, object]:
    """Validate signature, issuer, audience, expiry and access-token purpose."""
    try:
        claims = jwt.decode(
            token,
            _signing_key(),
            algorithms=[ALGORITHM],
            issuer=ISSUER,
            audience=AUDIENCE,
            options={"require": ["sub", "role", "token_use", "iat", "nbf", "exp", "jti"]},
        )
    except jwt.PyJWTError as exc:
        raise AuthenticationError("Invalid or expired access token") from exc

    if claims.get("token_use") != "access":
        raise AuthenticationError("Invalid token purpose")
    if not isinstance(claims.get("sub"), str) or not claims["sub"]:
        raise AuthenticationError("Invalid token subject")
    try:
        Role(claims.get("role"))
    except (ValueError, TypeError) as exc:
        raise AuthenticationError("Invalid token role") from exc
    return claims
