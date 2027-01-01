"""Isolated evidence attestation service.

Only the internal assessment API may call this service. It authenticates the
caller separately from the evidence HMAC key and signs canonical evidence facts.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from typing import Any

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, ConfigDict, Field

app = FastAPI(title="Z-yron Evidence Verifier", docs_url=None, redoc_url=None)

_SECRET_FIELDS = re.compile(
    r"(authorization|cookie|password|passwd|secret|token|api[_-]?key|private[_-]?key|"
    r"request[_-]?body|response[_-]?body)", re.IGNORECASE
)


class AttestationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    finding_key: str = Field(min_length=64, max_length=64, pattern=r"^[a-f0-9]{64}$")
    source_id: str = Field(min_length=1, max_length=80)
    check_id: str = Field(min_length=1, max_length=100)
    outcome: str = Field(pattern=r"^(supports|refutes|inconclusive)$")
    evidence: dict[str, Any]


def _required(name: str) -> str:
    value = os.getenv(name, "").strip()
    file_path = os.getenv(f"{name}_FILE", "").strip()
    if file_path:
        try:
            with open(file_path, encoding="utf-8") as handle:
                value = handle.read().strip()
        except OSError as exc:
            raise HTTPException(status_code=503, detail="Verifier secret is unavailable") from exc
    if not value:
        raise HTTPException(status_code=503, detail="Verifier is not configured")
    return value


def _validate_evidence(value: Any, *, depth: int = 0) -> None:
    if depth > 8:
        raise HTTPException(status_code=422, detail="Evidence nesting is too deep")
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str) or _SECRET_FIELDS.search(key):
                raise HTTPException(status_code=422, detail="Sensitive evidence field rejected")
            _validate_evidence(item, depth=depth + 1)
    elif isinstance(value, list):
        if len(value) > 500:
            raise HTTPException(status_code=422, detail="Evidence array is too large")
        for item in value:
            _validate_evidence(item, depth=depth + 1)
    elif isinstance(value, str):
        if len(value) > 4096:
            raise HTTPException(status_code=422, detail="Evidence string is too large")
    elif value is None or isinstance(value, (bool, int, float)):
        if isinstance(value, float) and (value != value or abs(value) == float("inf")):
            raise HTTPException(status_code=422, detail="Non-finite evidence number")
    else:
        raise HTTPException(status_code=422, detail="Evidence must be JSON data")


def _canonical_message(payload: AttestationRequest) -> bytes:
    evidence_identity_payload = {
        "finding": payload.finding_key,
        "source": payload.source_id,
        "check": payload.check_id,
        "outcome": payload.outcome,
        "evidence": payload.evidence,
    }
    evidence_json = json.dumps(
        evidence_identity_payload, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False,
    )
    evidence_hash = hashlib.sha256(evidence_json.encode()).hexdigest()
    message = {
        "finding_key": payload.finding_key,
        "source_id": payload.source_id,
        "check_id": payload.check_id,
        "outcome": payload.outcome,
        "evidence_hash": evidence_hash,
    }
    return json.dumps(
        message, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
    ).encode("utf-8")


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "zyron-evidence-verifier"}


@app.get("/ready")
async def ready() -> dict[str, str]:
    _required("ZYRON_EVIDENCE_VERIFIER_IDS")
    if len(_required("ZYRON_EVIDENCE_VERIFIER_HMAC_KEY").encode()) < 32:
        raise HTTPException(status_code=503, detail="Verifier key is too short")
    _required("ZYRON_EVIDENCE_VERIFIER_SERVICE_TOKEN")
    return {"status": "ready"}


@app.post("/v1/attest")
async def attest(
    payload: AttestationRequest,
    authorization: str | None = Header(default=None),
) -> dict[str, str]:
    expected_token = _required("ZYRON_EVIDENCE_VERIFIER_SERVICE_TOKEN")
    supplied = authorization.removeprefix("Bearer ").strip() if authorization else ""
    if not supplied or not hmac.compare_digest(supplied, expected_token):
        raise HTTPException(status_code=401, detail="Unauthorized")
    _validate_evidence(payload.evidence)
    encoded = json.dumps(
        payload.evidence, sort_keys=True, separators=(",", ":"),
        ensure_ascii=True, allow_nan=False,
    ).encode()
    if len(encoded) > 64_000:
        raise HTTPException(status_code=413, detail="Evidence exceeds 64 KB")
    verifier_id = _required("ZYRON_EVIDENCE_VERIFIER_ID")
    allowed = {
        item.strip() for item in _required("ZYRON_EVIDENCE_VERIFIER_IDS").split(",")
        if item.strip()
    }
    if verifier_id not in allowed:
        raise HTTPException(status_code=503, detail="Verifier identity is not allowlisted")
    key = _required("ZYRON_EVIDENCE_VERIFIER_HMAC_KEY").encode()
    if len(key) < 32:
        raise HTTPException(status_code=503, detail="Verifier key is too short")
    signature = hmac.new(key, _canonical_message(payload), hashlib.sha256).hexdigest()
    return {"verifier_id": verifier_id, "signature": signature}
