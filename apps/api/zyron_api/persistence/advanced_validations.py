"""Durable owner-scoped persistence for advanced technique evidence lineage."""
from __future__ import annotations

import json
from typing import Any
from uuid import UUID

from zyron_api.persistence.db_pool import connection


async def record_advanced_validation(
    *,
    scan_id: UUID,
    owner_id: str,
    scope_snapshot_id: str,
    target_origin: str,
    technique_id: int,
    technique: str,
    primary_adapter: str,
    verifier_adapter: str | None,
    outcome: str,
    confidence: float,
    validation_status: str,
    primary_fingerprint: str,
    verification_fingerprint: str | None,
    combined_fingerprint: str,
    evidence: dict[str, Any],
    provenance: str,
) -> bool:
    """Insert one immutable validation record; replayed fingerprints are ignored."""
    if validation_status not in {"potential", "confirmed", "inconclusive"}:
        raise ValueError("Unsupported validation status")
    if validation_status == "confirmed" and (
        verifier_adapter is None or verification_fingerprint is None or confidence < 0.8
    ):
        raise ValueError("Confirmed evidence requires an independent verifier and confidence >= 0.8")
    encoded = json.dumps(evidence, sort_keys=True, separators=(",", ":"), allow_nan=False)
    if len(encoded.encode("utf-8")) > 64_000:
        raise ValueError("Advanced validation evidence exceeds 64 KB")
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                INSERT INTO advanced_validation_records (
                    scan_id, owner_id, scope_snapshot_id, target_origin, technique_id,
                    technique, primary_adapter, verifier_adapter, outcome, confidence,
                    validation_status, primary_fingerprint, verification_fingerprint,
                    combined_fingerprint, evidence, provenance
                ) VALUES (
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                    %s::jsonb, %s
                )
                ON CONFLICT (scan_id, combined_fingerprint) DO NOTHING
                """,
                (
                    scan_id, owner_id[:200], scope_snapshot_id, target_origin[:2048],
                    technique_id, technique[:100], primary_adapter[:100],
                    verifier_adapter[:100] if verifier_adapter else None, outcome[:100],
                    confidence, validation_status, primary_fingerprint,
                    verification_fingerprint, combined_fingerprint, encoded,
                    provenance[:500],
                ),
            )
            return cursor.rowcount == 1


async def list_advanced_validations(
    *, scan_id: UUID, owner_id: str, limit: int = 100,
) -> list[dict[str, Any]]:
    if not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500")
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                SELECT validation_id, scan_id, scope_snapshot_id, target_origin,
                       technique_id, technique, primary_adapter, verifier_adapter,
                       outcome, confidence, validation_status, primary_fingerprint,
                       verification_fingerprint, combined_fingerprint, evidence,
                       provenance, created_at
                FROM advanced_validation_records
                WHERE scan_id = %s AND owner_id = %s
                ORDER BY created_at DESC
                LIMIT %s
                """,
                (scan_id, owner_id, limit),
            )
            return [dict(row) for row in await cursor.fetchall()]
