"""Owner-scoped finding persistence, atomic audit and deterministic report aggregation."""
from __future__ import annotations

import hashlib
import json
from typing import Any
from uuid import UUID

from zyron_api.persistence.db_pool import connection
from zyron_api.findings.evidence_collector import (
    IndependentEvidenceCollector,
    finding_identity,
    has_trusted_verifier_attestation,
)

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
    evidence_outcome: str = "supports",
) -> bool:
    """Persist one source observation and recompute the scan-wide finding atomically."""
    import math

    if status != "potential":
        raise ValueError("Pipeline findings must remain potential until independent verification")
    if evidence_outcome not in {"supports", "refutes", "inconclusive"}:
        raise ValueError("Unsupported evidence outcome")
    if severity not in {"info", "low", "medium", "high", "critical"}:
        raise ValueError("Unsupported finding severity")
    if (
        not isinstance(confidence, (int, float))
        or isinstance(confidence, bool)
        or not math.isfinite(confidence)
        or not 0 <= confidence <= 1
    ):
        raise ValueError("Finding confidence must be finite and between 0 and 1")
    if not all(
        isinstance(value, str) and value.strip()
        for value in (agent_id, category, title, target, remediation)
    ):
        raise ValueError("Finding identity and remediation are required")
    if (
        len(agent_id) > 80 or len(category) > 100 or len(title) > 500
        or len(target) > 2048 or len(remediation) > 4000
    ):
        raise ValueError("Finding fields exceed their persistence limits")
    if not isinstance(evidence, dict):
        raise ValueError("Finding evidence must be a JSON object")
    encoded = json.dumps(evidence, sort_keys=True, separators=(",", ":"), allow_nan=False)
    if len(encoded.encode()) > 64_000:
        raise ValueError("Finding evidence exceeds 64 KB")
    check_id = str(evidence.get("check_id") or evidence.get("scanner") or category)[:100]
    finding_key = finding_identity(category=category, target=target, title=title)
    evidence_facts = {
        key: value for key, value in evidence.items() if key != "verifier_attestation"
    }
    independently_verified = has_trusted_verifier_attestation(
        finding_key=finding_key, source_id=agent_id[:80], check_id=check_id,
        outcome=evidence_outcome, evidence=evidence_facts,
    )
    if not independently_verified and confidence > 0.69:
        raise ValueError("Unverified findings must have confidence at or below 0.69")
    collector = IndependentEvidenceCollector()
    async with connection() as conn:
        async with conn.cursor() as cursor:
            # Serialize recomputation for this stable finding identity across workers.
            await cursor.execute(
                "SELECT pg_advisory_xact_lock(hashtext(%s))",
                (f"{scan_id}:{finding_key}",),
            )
            await cursor.execute(
                """
                INSERT INTO finding_evidence_observations (
                    scan_id, finding_key, evidence_hash, category, target, title,
                    source_id, check_id, outcome, confidence,
                    independently_verified, evidence
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                ON CONFLICT (scan_id, evidence_hash) DO NOTHING
                RETURNING observation_id
                """,
                (scan_id, finding_key, hashlib.sha256(
                    json.dumps(
                        {
                            "finding": finding_key,
                            "source": agent_id[:80],
                            "check": check_id,
                            "outcome": evidence_outcome,
                            "evidence": evidence,
                        },
                        sort_keys=True,
                        separators=(",", ":"),
                        ensure_ascii=True,
                        allow_nan=False,
                    ).encode()
                ).hexdigest(),
                 category[:100], target[:2048], title[:500], agent_id[:80],
                 check_id, evidence_outcome, confidence, independently_verified, encoded),
            )
            inserted = cursor.fetchone() is not None
            await cursor.execute(
                """
                SELECT source_id, check_id, outcome, confidence,
                       independently_verified, evidence
                FROM finding_evidence_observations
                WHERE scan_id = %s AND finding_key = %s
                ORDER BY observation_id
                """,
                (scan_id, finding_key),
            )
            for row in await cursor.fetchall():
                collector.add(
                    category=category, target=target, title=title,
                    source_id=row["source_id"], check_id=row["check_id"],
                    outcome=row["outcome"], confidence=float(row["confidence"]),
                    evidence=row["evidence"],
                    independently_verified=row["independently_verified"],
                )
            adjudicated = collector.findings()[0]
            await cursor.execute(
                """
                INSERT INTO findings (
                    scan_id, agent_id, category, severity, confidence, status,
                    title, target, evidence, remediation
                ) VALUES (%s, 'evidence-collector', %s, %s, %s, %s, %s, %s, %s::jsonb, %s)
                ON CONFLICT (scan_id, agent_id, target, title)
                DO UPDATE SET
                    confidence = EXCLUDED.confidence,
                    status = CASE
                        WHEN findings.status IN ('accepted_risk', 'false_positive')
                        THEN findings.status ELSE EXCLUDED.status END,
                    evidence = EXCLUDED.evidence,
                    severity = CASE
                        WHEN CASE EXCLUDED.severity
                            WHEN 'critical' THEN 5 WHEN 'high' THEN 4
                            WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END
                        > CASE findings.severity
                            WHEN 'critical' THEN 5 WHEN 'high' THEN 4
                            WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END
                        THEN EXCLUDED.severity ELSE findings.severity END,
                    remediation = EXCLUDED.remediation
                """,
                (scan_id, category[:100], severity, adjudicated["confidence"],
                 adjudicated["status"], title[:500], target[:2048],
                 json.dumps({
                     "finding_key": finding_key,
                     "independent_source_count": adjudicated["independent_source_count"],
                     "supporting_source_count": adjudicated["supporting_source_count"],
                     "refuting_source_count": adjudicated["refuting_source_count"],
                     "observations": adjudicated["evidence"],
                 }, sort_keys=True, separators=(",", ":"), allow_nan=False),
                 remediation[:4000]),
            )
            if inserted:
                await cursor.execute(
                    """
                    INSERT INTO audit_events (
                        actor_id, action, resource_type, resource_id, outcome, details
                    ) VALUES (%s, 'finding.evidence_recorded', 'scan', %s,
                              'completed', %s::jsonb)
                    """,
                    (agent_id[:200], str(scan_id), json.dumps({
                        "finding_key": finding_key, "check_id": check_id,
                        "outcome": evidence_outcome, "confidence": confidence,
                        "independently_verified": independently_verified,
                    }, separators=(",", ":"))),
                )
            return inserted
