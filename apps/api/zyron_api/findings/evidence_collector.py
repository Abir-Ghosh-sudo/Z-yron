"""Independent evidence collection and conservative finding adjudication.

Agent output is untrusted. This module deduplicates evidence by stable identity,
tracks independent provenance, and never treats a single unverified signal as proof.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
from collections import defaultdict
from collections.abc import Mapping
from typing import Any


class EvidenceValidationError(ValueError):
    """Raised when an evidence observation is malformed or unsafe."""


def finding_identity(*, category: str, target: str, title: str) -> str:
    values = [value.strip().casefold() for value in (category, target, title)]
    if any(not value for value in values):
        raise EvidenceValidationError("Finding category, target and title are required")
    payload = json.dumps(values, ensure_ascii=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


def evidence_identity(*, finding_key: str, source_id: str, check_id: str,
                      outcome: str, evidence: Mapping[str, Any]) -> str:
    if outcome not in {"supports", "refutes", "inconclusive"}:
        raise EvidenceValidationError("Unsupported evidence outcome")
    if not finding_key or not source_id or not check_id:
        raise EvidenceValidationError("Evidence identity fields are required")
    try:
        encoded = json.dumps(
            {"finding": finding_key, "source": source_id, "check": check_id,
             "outcome": outcome, "evidence": evidence},
            sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False,
        )
    except (TypeError, ValueError, RecursionError) as exc:
        raise EvidenceValidationError("Evidence must be finite JSON data") from exc
    if len(encoded.encode()) > 64_000:
        raise EvidenceValidationError("Evidence exceeds 64 KB")
    return hashlib.sha256(encoded.encode()).hexdigest()


def verifier_attestation_message(*, finding_key: str, source_id: str, check_id: str,
                                 outcome: str, evidence: Mapping[str, Any]) -> bytes:
    """Return the canonical bytes an isolated verifier must authenticate."""
    digest = evidence_identity(
        finding_key=finding_key, source_id=source_id, check_id=check_id,
        outcome=outcome, evidence=evidence,
    )
    return json.dumps(
        {"finding_key": finding_key, "source_id": source_id, "check_id": check_id,
         "outcome": outcome, "evidence_hash": digest},
        sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("utf-8")


def has_trusted_verifier_attestation(*, finding_key: str, source_id: str,
                                     check_id: str, outcome: str,
                                     evidence: Mapping[str, Any]) -> bool:
    """Trust verification only when an allowlisted verifier signs the exact evidence.

    The HMAC key is server-side only. Caller-controlled boolean flags and labels
    are never sufficient to promote an observation to independently verified.
    """
    attestation = evidence.get("verifier_attestation")
    if not isinstance(attestation, Mapping):
        return False
    verifier_id = attestation.get("verifier_id")
    signature = attestation.get("signature")
    allowed = {
        item.strip() for item in os.getenv("ZYRON_EVIDENCE_VERIFIER_IDS", "").split(",")
        if item.strip()
    }
    secret = os.getenv("ZYRON_EVIDENCE_VERIFIER_HMAC_KEY", "")
    secret_file = os.getenv("ZYRON_EVIDENCE_VERIFIER_HMAC_KEY_FILE", "").strip()
    if secret_file:
        try:
            with open(secret_file, encoding="utf-8") as handle:
                secret = handle.read().strip()
        except OSError:
            return False
    if (not isinstance(verifier_id, str) or verifier_id not in allowed
            or not isinstance(signature, str) or len(signature) != 64
            or len(secret.encode("utf-8")) < 32):
        return False
    facts = {key: value for key, value in evidence.items() if key != "verifier_attestation"}
    expected = hmac.new(
        secret.encode("utf-8"),
        verifier_attestation_message(
            finding_key=finding_key, source_id=source_id, check_id=check_id,
            outcome=outcome, evidence=facts,
        ),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(signature.lower(), expected)


class IndependentEvidenceCollector:
    """Collect replay-safe observations and adjudicate using distinct source IDs."""

    def __init__(self) -> None:
        self._items: dict[str, dict[str, Any]] = {}

    def add(self, *, category: str, target: str, title: str, source_id: str,
            check_id: str, outcome: str, confidence: float,
            evidence: Mapping[str, Any], independently_verified: bool = False) -> str:
        if (
            not isinstance(confidence, (int, float))
            or isinstance(confidence, bool)
            or not math.isfinite(confidence)
            or not 0 <= confidence <= 1
        ):
            raise EvidenceValidationError("Confidence must be finite and between 0 and 1")
        if not isinstance(evidence, Mapping):
            raise EvidenceValidationError("Evidence must be an object")
        finding_key = finding_identity(category=category, target=target, title=title)
        evidence_key = evidence_identity(
            finding_key=finding_key, source_id=source_id, check_id=check_id,
            outcome=outcome, evidence=evidence,
        )
        self._items.setdefault(evidence_key, {
            "evidence_id": evidence_key,
            "finding_key": finding_key,
            "category": category.strip(),
            "target": target.strip(),
            "title": title.strip(),
            "source_id": source_id.strip(),
            "check_id": check_id.strip(),
            "outcome": outcome,
            "confidence": float(confidence),
            "independently_verified": bool(independently_verified),
            "evidence": dict(evidence),
        })
        return evidence_key

    def findings(self) -> list[dict[str, Any]]:
        grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for item in self._items.values():
            grouped[item["finding_key"]].append(item)

        output = []
        for finding_key, items in grouped.items():
            # A source contributes only its strongest observation; retries and aliases
            # from one agent cannot manufacture independent corroboration.
            by_source: dict[str, dict[str, Any]] = {}
            for item in items:
                current = by_source.get(item["source_id"])
                if current is None or (
                    item["independently_verified"], item["confidence"]
                ) > (
                    current["independently_verified"], current["confidence"]
                ):
                    by_source[item["source_id"]] = item
            sources = list(by_source.values())
            # Keep one strongest observation per source *and outcome*. A source that
            # reports both support and refutation must remain a conflict, not have one
            # side silently discarded by confidence ordering.
            per_outcome: dict[str, dict[str, dict[str, Any]]] = {
                "supports": {}, "refutes": {}
            }
            for item in items:
                if item["outcome"] not in per_outcome:
                    continue
                current = per_outcome[item["outcome"]].get(item["source_id"])
                if current is None or (
                    item["independently_verified"], item["confidence"]
                ) > (
                    current["independently_verified"], current["confidence"]
                ):
                    per_outcome[item["outcome"]][item["source_id"]] = item
            supporting = list(per_outcome["supports"].values())
            refuting = list(per_outcome["refutes"].values())
            verified_support = [item for item in supporting if item["independently_verified"]]
            verified_refutation = [item for item in refuting if item["independently_verified"]]

            # Confidence follows the adjudicated direction. Refutation-only
            # evidence must not be reported with zero confidence merely because
            # there are no supporting observations.
            support_confidence = 1.0 - math.prod(
                1.0 - item["confidence"] for item in supporting
            )
            refutation_confidence = 1.0 - math.prod(
                1.0 - item["confidence"] for item in refuting
            )
            if verified_refutation and not supporting:
                confidence = refutation_confidence
                status = "false_positive"
            else:
                confidence = support_confidence
                if not verified_support:
                    confidence = min(confidence, 0.69)
                if verified_support and not verified_refutation:
                    status = "confirmed" if confidence >= 0.8 else "potential"
                else:
                    status = "potential"

            exemplar = items[0]
            output.append({
                "finding_key": finding_key,
                "category": exemplar["category"],
                "target": exemplar["target"],
                "title": exemplar["title"],
                "status": status,
                "confidence": round(min(max(confidence, 0.0), 1.0), 4),
                "independent_source_count": len(sources),
                "supporting_source_count": len(supporting),
                "refuting_source_count": len(refuting),
                "evidence": sorted(items, key=lambda item: item["evidence_id"]),
            })
        return sorted(output, key=lambda item: item["finding_key"])
