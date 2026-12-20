"""Owner-scoped finding persistence and report aggregation."""
from __future__ import annotations

from typing import Any
from uuid import UUID

from zyron_api.persistence.db_pool import connection

_ALLOWED_STATUSES = frozenset({"potential", "confirmed", "false_positive", "accepted_risk"})


async def list_scan_findings(*, scan_id: UUID, requested_by: str, limit: int = 200) -> list[dict[str, Any]]:
    query = """
        SELECT f.finding_id, f.scan_id, f.agent_id, f.category, f.severity,
               f.confidence, f.status, f.title, f.target, f.evidence,
               f.remediation, f.created_at
        FROM findings AS f
        JOIN scans AS s ON s.scan_id = f.scan_id
        WHERE f.scan_id = %s AND s.requested_by = %s
        ORDER BY CASE f.severity
            WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2
            WHEN 'low' THEN 3 ELSE 4 END, f.created_at DESC
        LIMIT %s
    """
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (scan_id, requested_by, limit))
            return [dict(row) for row in await cursor.fetchall()]


async def update_finding_status(*, finding_id: UUID, requested_by: str, status: str) -> dict[str, Any] | None:
    if status not in _ALLOWED_STATUSES:
        raise ValueError("Unsupported finding status")
    query = """
        UPDATE findings AS f SET status = %s
        FROM scans AS s
        WHERE f.finding_id = %s AND f.scan_id = s.scan_id
          AND s.requested_by = %s
        RETURNING f.finding_id, f.scan_id, f.agent_id, f.category, f.severity,
                  f.confidence, f.status, f.title, f.target, f.evidence,
                  f.remediation, f.created_at
    """
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (status, finding_id, requested_by))
            row = await cursor.fetchone()
            return dict(row) if row else None


def summarize_findings(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Build a deterministic report summary from already-authorized finding rows."""
    severities = ("critical", "high", "medium", "low", "info")
    statuses = ("potential", "confirmed", "false_positive", "accepted_risk")
    return {
        "total": len(findings),
        "by_severity": {value: sum(item.get("severity") == value for item in findings) for value in severities},
        "by_status": {value: sum(item.get("status") == value for item in findings) for value in statuses},
    }
