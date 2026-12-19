"""Runtime configuration validation for security-sensitive deployment settings."""
from __future__ import annotations

import os


_PLACEHOLDER_PREFIXES = ("replace-with-", "change-me", "your-", "example-")


def validate_runtime_configuration() -> None:
    """Reject missing or placeholder signing secrets before serving requests.

    Unit tests may set APP_ENV=test and provide their own deterministic secrets.
    Production additionally requires explicit database and Redis endpoints.
    """
    environment = os.getenv("APP_ENV", "development").strip().lower()
    if environment == "test":
        return

    signing_key = os.getenv("ZYRON_SECRET_KEY", "")
    if len(signing_key.encode("utf-8")) < 32:
        raise RuntimeError("ZYRON_SECRET_KEY must contain at least 32 bytes")
    if signing_key.strip().lower().startswith(_PLACEHOLDER_PREFIXES):
        raise RuntimeError("ZYRON_SECRET_KEY is still a template placeholder")

    if environment in {"production", "prod"}:
        missing = [
            name
            for name in ("DATABASE_URL", "REDIS_URL")
            if not os.getenv(name, "").strip()
        ]
        if missing:
            raise RuntimeError(
                "Production configuration is missing: " + ", ".join(missing)
            )
