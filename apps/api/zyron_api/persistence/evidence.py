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
    """Persist deterministic potential findings for missing HTTP response headers."""
    if len(missing_headers) > 6:
        raise ValueError("Too many missing security headers")
    async with connection() as conn:
        async with conn.cursor() as cursor:
            for header in missing_headers:
                await cursor.execute(
                    """
                    INSERT INTO findings (
                        scan_id, agent_id, category, severity, confidence, status,
                        title, target, evidence, remediation
                    ) VALUES (
                        %s, 'passive-http', 'HTTP Security', 'low', 0.55, 'potential',
                        %s, %s, %s::jsonb,
                        'Configure the response header with a value appropriate for the application.'
                    )
                    ON CONFLICT (scan_id, agent_id, target, title) DO NOTHING
                    """,
                    (
                        scan_id,
                        f"Missing HTTP security header: {header}",
                        target_origin,
                        json.dumps({
                            "check_id": "ZY-PASSIVE-HTTP-HEADERS-001",
                            "missing_header": header,
                            "assessment": "passive-header-presence-only",
                        }),
                    ),
                )
