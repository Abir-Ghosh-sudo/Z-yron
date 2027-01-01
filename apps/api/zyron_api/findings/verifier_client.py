"""Internal client for the isolated evidence verifier service."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import httpx


class EvidenceVerifierUnavailable(RuntimeError):
    """Raised when the isolated verifier cannot provide a valid attestation."""


def _read_service_token() -> str:
    path = os.getenv("ZYRON_EVIDENCE_VERIFIER_SERVICE_TOKEN_FILE", "").strip()
    if path:
        try:
            return Path(path).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise EvidenceVerifierUnavailable("Verifier service credential is unavailable") from exc
    return os.getenv("ZYRON_EVIDENCE_VERIFIER_SERVICE_TOKEN", "").strip()


async def request_verifier_attestation(
    *, finding_key: str, source_id: str, check_id: str,
    outcome: str, evidence: dict[str, Any],
) -> dict[str, str]:
    """Request an exact-evidence attestation over the private Compose network."""
    base_url = os.getenv("ZYRON_EVIDENCE_VERIFIER_URL", "").strip().rstrip("/")
    token = _read_service_token()
    if not base_url or not token:
        raise EvidenceVerifierUnavailable("Evidence verifier service is not configured")
    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(5.0, connect=2.0), follow_redirects=False, trust_env=False,
        ) as client:
            response = await client.post(
                f"{base_url}/v1/attest",
                headers={"Authorization": f"Bearer {token}"},
                json={
                    "finding_key": finding_key, "source_id": source_id,
                    "check_id": check_id, "outcome": outcome, "evidence": evidence,
                },
            )
            response.raise_for_status()
            payload = response.json()
    except (httpx.HTTPError, ValueError) as exc:
        raise EvidenceVerifierUnavailable("Evidence verifier request failed") from exc
    if (
        not isinstance(payload, dict)
        or not isinstance(payload.get("verifier_id"), str)
        or not isinstance(payload.get("signature"), str)
        or len(payload["signature"]) != 64
    ):
        raise EvidenceVerifierUnavailable("Evidence verifier returned an invalid attestation")
    return payload
