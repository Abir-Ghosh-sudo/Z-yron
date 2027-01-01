"""Optional local-only cross-encoder reranking client."""
from __future__ import annotations

import math
import os
from urllib.parse import urlsplit

import httpx


def _endpoint() -> str:
    value = os.getenv("ZYRON_RAG_RERANKER_URL", "http://rag-reranker:8081").rstrip("/")
    parsed = urlsplit(value)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Invalid local reranker endpoint") from exc
    allowed = parsed.hostname in {"rag-reranker", "localhost", "127.0.0.1", "::1"}
    if parsed.scheme != "http" or not allowed or port not in {None, 8081}:
        raise ValueError("Reranker must use the local Compose service or loopback")
    if parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
        raise ValueError("Invalid local reranker endpoint")
    return value + "/v1/rerank"


async def rerank_candidates(
    query: str, candidates: list[dict[str, object]],
) -> tuple[list[dict[str, object]], bool]:
    """Rerank at most 50 candidates; unavailable local models fail open to base ranking."""
    if not candidates:
        return candidates, False
    bounded = candidates[:50]
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(45, connect=2)) as client:
            response = await client.post(
                _endpoint(),
                json={
                    "query": query[:2_000],
                    "documents": [
                        str(item.get("excerpt") or "")[:12_000] for item in bounded
                    ],
                },
            )
            response.raise_for_status()
            payload = response.json()
        scores = payload.get("scores") if isinstance(payload, dict) else None
        if (
            not isinstance(scores, list)
            or len(scores) != len(bounded)
            or any(
                isinstance(score, bool)
                or not isinstance(score, (int, float))
                or not math.isfinite(score)
                for score in scores
            )
        ):
            return candidates, False
    except (httpx.HTTPError, OSError, ValueError):
        return candidates, False

    reranked = [
        {**item, "cross_encoder_score": round(float(score), 6)}
        for item, score in zip(bounded, scores, strict=True)
    ]
    reranked.sort(
        key=lambda item: (
            item["cross_encoder_score"], item.get("score", 0),
            item.get("chunk_id", ""),
        ),
        reverse=True,
    )
    return reranked + candidates[50:], True
