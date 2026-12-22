"""Append-only audit event persistence with defensive metadata sanitization."""
from __future__ import annotations

import json
import re
from typing import Any

from zyron_api.persistence.db_pool import connection

_SENSITIVE_KEY = re.compile(
    r"(?:pass(?:word)?|secret|token|authorization|credential|api[_-]?key|cookie|"
    r"private[_-]?key|client[_-]?secret)",
    re.IGNORECASE,
)
_MAX_DEPTH = 5
_MAX_ITEMS = 100
_MAX_STRING = 1000
_MAX_DETAILS_BYTES = 16_384


def _sanitize(value: Any, *, depth: int = 0) -> Any:
    """Bound nested audit data and redact values under secret-like keys."""
    if depth > _MAX_DEPTH:
        return "[depth-limited]"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return value[:_MAX_STRING]
    if isinstance(value, dict):
        clean: dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= _MAX_ITEMS:
                clean["_truncated"] = True
                break
            safe_key = str(key)[:100]
            clean[safe_key] = (
                "[REDACTED]" if _SENSITIVE_KEY.search(safe_key)
                else _sanitize(item, depth=depth + 1)
            )
        return clean
    if isinstance(value, (list, tuple, set)):
        items = list(value)
        clean_items = [_sanitize(item, depth=depth + 1) for item in items[:_MAX_ITEMS]]
        if len(items) > _MAX_ITEMS:
            clean_items.append("[truncated]")
        return clean_items
    return str(value)[:_MAX_STRING]


def sanitize_audit_details(details: dict[str, Any] | None) -> dict[str, Any]:
    """Return bounded JSON-safe metadata with secret-bearing keys redacted."""
    clean = _sanitize(details or {})
    if not isinstance(clean, dict):
        return {"value": clean}
    encoded = json.dumps(clean, separators=(",", ":"), ensure_ascii=True)
    if len(encoded.encode("utf-8")) > _MAX_DETAILS_BYTES:
        return {"truncated": True, "original_size_bytes": len(encoded.encode("utf-8"))}
    return clean


async def record_audit_event(
    *,
    actor_id: str,
    action: str,
    resource_type: str,
    resource_id: str,
    outcome: str,
    details: dict[str, Any] | None = None,
) -> None:
    """Persist a sanitized security event; credential-like fields are always redacted."""
    if outcome not in {"allowed", "denied", "completed", "failed"}:
        raise ValueError("Unsupported audit outcome")
    query = """
        INSERT INTO audit_events (
            actor_id, action, resource_type, resource_id, outcome, details
        ) VALUES (%s, %s, %s, %s, %s, %s::jsonb)
    """
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                query,
                (
                    actor_id[:200],
                    action[:100],
                    resource_type[:100],
                    resource_id[:200],
                    outcome,
                    json.dumps(sanitize_audit_details(details)),
                ),
            )
