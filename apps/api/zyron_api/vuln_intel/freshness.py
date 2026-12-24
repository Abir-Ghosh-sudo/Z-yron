"""Feed freshness and ingestion health calculations."""
from __future__ import annotations
from datetime import UTC, datetime, timedelta
from typing import Any

def freshness_status(last_success: datetime | None, *, now: datetime | None = None, max_age: timedelta = timedelta(hours=24)) -> dict[str, Any]:
    current = now or datetime.now(UTC)
    max_age_seconds = max_age.total_seconds()
    if current.tzinfo is None or (last_success is not None and last_success.tzinfo is None):
        raise ValueError("Freshness timestamps must be timezone-aware")
    if max_age_seconds <= 0:
        raise ValueError("Freshness window must be positive")
    if last_success is None:
        return {"status": "never_synced", "last_success": None, "age_seconds": None, "max_age_seconds": int(max_age_seconds)}
    age = (current - last_success).total_seconds()
    if age < 0:
        status = "clock_skew"
    else:
        status = "fresh" if age <= max_age_seconds else "stale"
    return {"status": status, "last_success": last_success.isoformat(), "age_seconds": int(age), "max_age_seconds": int(max_age_seconds)}

def feed_health(rows: list[dict[str, Any]], *, now: datetime | None = None) -> dict[str, Any]:
    current = now or datetime.now(UTC)
    feeds = []
    for row in rows[:100]:
        result = freshness_status(row.get("last_success"), now=current, max_age=timedelta(seconds=int(row.get("max_age_seconds", 86400))))
        feeds.append({"source": str(row.get("source", "unknown")), **result, "last_error_code": row.get("last_error_code")})
    return {"feeds": feeds, "stale_count": sum(item["status"] in {"stale", "never_synced", "clock_skew"} for item in feeds), "feed_count": len(feeds)}
