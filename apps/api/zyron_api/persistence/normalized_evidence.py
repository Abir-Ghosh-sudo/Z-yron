"""Evidence persistence extensions for normalized, replay-safe scan records."""
from __future__ import annotations

import json
from uuid import UUID

from zyron_api.persistence.db_pool import connection
from zyron_api.scans.evidence import NormalizedEvidence


async def record_normalized_evidence(*, scan_id: UUID,
                                     evidence: NormalizedEvidence,
                                     provenance: str) -> bool:
    """Persist normalized evidence once by stable SHA-256 identity."""
    if len(provenance) > 500:
        raise ValueError("Evidence provenance exceeds 500 characters")
    details = {
        **evidence.details,
        "evidence_hash": evidence.evidence_hash,
        "independent_verification": evidence.independent_verification,
    }
    encoded = json.dumps(details, sort_keys=True, separators=(",", ":"), allow_nan=False)
    if len(encoded.encode()) > 64_000:
        raise ValueError("Evidence details exceed 64 KB")
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                INSERT INTO scan_evidence (
                    scan_id, target_origin, check_id, outcome, details,
                    evidence_hash, technique_id, confidence, validation_status,
                    independent_verification, provenance
                ) VALUES (%s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s, %s)
                ON CONFLICT (evidence_hash) WHERE evidence_hash IS NOT NULL DO NOTHING
                """,
                (scan_id, evidence.target_origin, evidence.check_id, evidence.outcome,
                 encoded, evidence.evidence_hash, evidence.technique_id,
                 evidence.confidence, evidence.status,
                 evidence.independent_verification, provenance),
            )
            inserted = cursor.rowcount == 1
            if inserted:
                # Evidence insertion and its audit event share this transaction.
                await cursor.execute(
                    """
                    INSERT INTO audit_events (
                        actor_id, action, resource_type, resource_id, outcome, details
                    ) VALUES (
                        'system:evidence-collector', 'evidence.recorded',
                        'scan_evidence', %s, 'completed', %s::jsonb
                    )
                    """,
                    (
                        str(scan_id),
                        json.dumps({
                            "evidence_hash": evidence.evidence_hash,
                            "check_id": evidence.check_id,
                            "outcome": evidence.outcome,
                            "confidence": evidence.confidence,
                            "validation_status": evidence.status,
                            "independent_verification": evidence.independent_verification,
                            "provenance": provenance,
                        }, sort_keys=True, separators=(",", ":")),
                    ),
                )
            return inserted
