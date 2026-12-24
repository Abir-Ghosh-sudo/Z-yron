"""Owner-scoped finding persistence, atomic audit and deterministic report aggregation."""
from __future__ import annotations

import json
from typing import Any
from uuid import UUID

from zyron_api.persistence.db_pool import connection

_ALLOWED_STATUSES = frozenset({"potential", "confirmed", "false_positive", "accepted_risk"})


async def list_scan_findings(
    *, scan_id: UUID, requested_by: str, limit: int = 200
) -> list[dict[str, Any]]:
    if not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500")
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


async def update_finding_status(
    *, finding_id: UUID, requested_by: str, status: str
) -> dict[str, Any] | None:
    """Update triage state and append its audit event in one database transaction."""
    if status not in _ALLOWED_STATUSES:
        raise ValueError("Unsupported finding status")
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                UPDATE findings AS f SET status = %s
                FROM scans AS s
                WHERE f.finding_id = %s AND f.scan_id = s.scan_id
                  AND s.requested_by = %s
                RETURNING f.finding_id, f.scan_id, f.agent_id, f.category, f.severity,
                          f.confidence, f.status, f.title, f.target, f.evidence,
                          f.remediation, f.created_at
                """,
                (status, finding_id, requested_by),
            )
            row = await cursor.fetchone()
            if row is None:
                return None
            await cursor.execute(
                """
                INSERT INTO audit_events (
                    actor_id, action, resource_type, resource_id, outcome, details
                ) VALUES (%s, 'finding.status_update', 'finding', %s, 'completed', %s::jsonb)
                """,
                (requested_by[:200], str(finding_id), json.dumps({"status": status})),
            )
            return dict(row)


def summarize_findings(findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Build a deterministic report summary from already-authorized finding rows."""
    severities = ("critical", "high", "medium", "low", "info")
    statuses = ("potential", "confirmed", "false_positive", "accepted_risk")
    return {
        "total": len(findings),
        "by_severity": {
            value: sum(item.get("severity") == value for item in findings)
            for value in severities
        },
        "by_status": {
            value: sum(item.get("status") == value for item in findings)
            for value in statuses
        },
    }



async def record_pipeline_finding(
    *, scan_id: UUID, agent_id: str, category: str, severity: str,
    confidence: float, status: str, title: str, target: str,
    evidence: dict[str, Any], remediation: str,
) -> bool:
    """Persist a normalized potential finding idempotently; never auto-confirm."""
    if status != "potential":
        raise ValueError("Pipeline findings must remain potential until independent verification")
    if severity not in {"info", "low", "medium", "high", "critical"}:
        raise ValueError("Unsupported finding severity")
    if not 0 <= confidence <= 0.69:
        raise ValueError("Unverified findings must have confidence at or below 0.69")
    if not all((agent_id, category, title, target, remediation)):
        raise ValueError("Finding identity and remediation are required")
    encoded = json.dumps(evidence, sort_keys=True, separators=(",", ":"), allow_nan=False)
    if len(encoded.encode()) > 64_000:
        raise ValueError("Finding evidence exceeds 64 KB")
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                INSERT INTO findings (
                    scan_id, agent_id, category, severity, confidence, status,
                    title, target, evidence, remediation
                ) VALUES (%s, %s, %s, %s, %s, 'potential', %s, %s, %s::jsonb, %s)
                ON CONFLICT (scan_id, agent_id, target, title) DO NOTHING
                """,
                (scan_id, agent_id[:100], category[:100], severity, confidence,
                 title[:500], target[:2048], encoded, remediation[:4000]),
            )
            return cursor.rowcount == 1
