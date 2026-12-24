"""Normalized evidence, confidence scoring and replay-safe identity helpers."""
from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class NormalizedEvidence:
    evidence_hash: str
    technique_id: int
    check_id: str
    target_origin: str
    outcome: str
    confidence: float
    status: str
    independent_verification: str
    details: dict[str, Any]


def evidence_fingerprint(*, scan_id: str, target_origin: str, check_id: str,
                         technique_id: int, details: dict[str, Any]) -> str:
    """Stable hash used as an idempotency key; secret-bearing keys are rejected."""
    forbidden = {"authorization", "cookie", "set-cookie", "access_token",
                 "refresh_token", "id_token", "private_key", "raw_body"}
    if forbidden.intersection(str(key).lower() for key in details):
        raise ValueError("Evidence must not contain credentials or raw response bodies")
    payload = {
        "scan_id": scan_id, "target_origin": target_origin, "check_id": check_id,
        "technique_id": technique_id, "details": details,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=True, allow_nan=False, default=str).encode()
    if len(encoded) > 64_000:
        raise ValueError("Normalized evidence exceeds 64 KB")
    return hashlib.sha256(encoded).hexdigest()


def calculate_confidence(*, signal_strength: float, reproducibility: float,
                         source_reliability: float, scope_valid: bool,
                         independently_verified: bool) -> float:
    """Conservative deterministic score; verification is a gate, not a cosmetic bonus."""
    values = (signal_strength, reproducibility, source_reliability)
    if any(not isinstance(value, (int, float)) or not math.isfinite(value)
           or not 0 <= value <= 1 for value in values):
        raise ValueError("Confidence inputs must be finite values from 0 to 1")
    if not scope_valid:
        return 0.0
    score = 0.40 * signal_strength + 0.35 * reproducibility + 0.25 * source_reliability
    if not independently_verified:
        score = min(score, 0.69)
    return round(min(max(score, 0.0), 1.0), 4)


def normalize_evidence(*, scan_id: str, target_origin: str, check_id: str,
                       technique_id: int, outcome: str, details: dict[str, Any],
                       signal_strength: float, reproducibility: float,
                       source_reliability: float, scope_valid: bool,
                       independently_verified: bool) -> NormalizedEvidence:
    if outcome not in {"observed", "blocked", "error", "inconclusive"}:
        raise ValueError("Unsupported evidence outcome")
    confidence = calculate_confidence(
        signal_strength=signal_strength, reproducibility=reproducibility,
        source_reliability=source_reliability, scope_valid=scope_valid,
        independently_verified=independently_verified,
    )
    verified_state = "verified" if independently_verified else "not_verified"
    status = "confirmed" if independently_verified and confidence >= 0.8 and outcome == "observed" else "potential"
    return NormalizedEvidence(
        evidence_hash=evidence_fingerprint(
            scan_id=scan_id, target_origin=target_origin, check_id=check_id,
            technique_id=technique_id, details=details,
        ),
        technique_id=technique_id, check_id=check_id, target_origin=target_origin,
        outcome=outcome, confidence=confidence, status=status,
        independent_verification=verified_state, details=details,
    )
