"""Structured, owner-scoped scan evidence persistence."""
from __future__ import annotations

import json
from typing import Any
from uuid import UUID

from zyron_api.persistence.db_pool import connection


async def record_scan_evidence(
    *, scan_id: UUID, target_origin: str, check_id: str,
    outcome: str, details: dict[str, Any],
) -> None:
    if outcome not in {"observed", "blocked", "error"}:
        raise ValueError("Unsupported evidence outcome")
    if len(target_origin) > 2048 or len(check_id) > 100:
        raise ValueError("Evidence identity exceeds its limit")
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                INSERT INTO scan_evidence
                    (scan_id, target_origin, check_id, outcome, details)
                VALUES (%s, %s, %s, %s, %s::jsonb)
                ON CONFLICT (scan_id, target_origin, check_id)
                DO UPDATE SET outcome = EXCLUDED.outcome, details = EXCLUDED.details
                """,
                (scan_id, target_origin, check_id, outcome, json.dumps(details)),
            )


async def list_scan_evidence(
    *, scan_id: UUID, requested_by: str, limit: int = 200,
) -> list[dict[str, Any]]:
    if not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500")
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                SELECT e.evidence_id, e.scan_id, e.target_origin, e.check_id,
                       e.outcome, e.details, e.created_at
                FROM scan_evidence AS e
                JOIN scans AS s ON s.scan_id = e.scan_id
                WHERE e.scan_id = %s AND s.requested_by = %s
                ORDER BY e.created_at, e.target_origin
                LIMIT %s
                """,
                (scan_id, requested_by, limit),
            )
            return [dict(row) for row in await cursor.fetchall()]



async def record_security_header_findings(
    *, scan_id: UUID, target_origin: str, missing_headers: list[str],
) -> None:
    """Feed passive header observations through the shared deduplication pipeline."""
    from zyron_api.persistence.findings import record_pipeline_finding

    if len(missing_headers) > 6:
        raise ValueError("Too many missing security headers")
    for header in sorted(set(missing_headers)):
        await record_pipeline_finding(
            scan_id=scan_id,
            agent_id="passive-http",
            category="HTTP Security",
            severity="low",
            confidence=0.55,
            status="potential",
            title=f"Missing HTTP security header: {header}",
            target=target_origin,
            evidence={
                "check_id": "ZY-PASSIVE-HTTP-HEADERS-001",
                "missing_header": header,
                "assessment": "passive-header-presence-only",
                "independently_verified": False,
            },
            remediation=(
                "Configure the response header with a value appropriate for the application."
            ),
        )
