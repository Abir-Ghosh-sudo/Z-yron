"""Security-sensitive helpers for agent connection credentials."""
from __future__ import annotations

import hashlib
import secrets


def issue_connection_token() -> tuple[str, str]:
    """Return a high-entropy one-time token and its non-reversible lookup hash."""
    token = "zyr_agent_" + secrets.token_urlsafe(36)
    return token, hashlib.sha256(token.encode("utf-8")).hexdigest()


def hash_connection_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
