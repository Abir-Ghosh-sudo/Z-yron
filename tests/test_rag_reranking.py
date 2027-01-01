from __future__ import annotations

import httpx
import pytest

from zyron_api.rag.reranking import _endpoint, rerank_candidates


def test_reranker_endpoint_rejects_remote_hosts(monkeypatch):
    monkeypatch.setenv("ZYRON_RAG_RERANKER_URL", "http://example.com:8081")
    with pytest.raises(ValueError):
        _endpoint()


@pytest.mark.asyncio
async def test_reranker_returns_base_order_when_local_service_unavailable(monkeypatch):
    monkeypatch.setenv("ZYRON_RAG_RERANKER_URL", "http://127.0.0.1:8081")
    rows = [{"chunk_id": "a", "excerpt": "first", "score": 0.2}]
    result, used = await rerank_candidates("query", rows)
    assert result == rows
    assert used is False


@pytest.mark.asyncio
async def test_reranker_uses_finite_scores_and_preserves_tail(monkeypatch):
    monkeypatch.setenv("ZYRON_RAG_RERANKER_URL", "http://127.0.0.1:8081")
    class Response:
        def raise_for_status(self):
            return None
        def json(self):
            return {"scores": [0.1, 0.9]}
    class Client:
        def __init__(self, *args, **kwargs):
            pass
        async def __aenter__(self):
            return self
        async def __aexit__(self, *args):
            return None
        async def post(self, *args, **kwargs):
            return Response()
    monkeypatch.setattr(httpx, "AsyncClient", Client)
    rows = [
        {"chunk_id": "a", "excerpt": "one", "score": 0.8},
        {"chunk_id": "b", "excerpt": "two", "score": 0.2},
    ]
    result, used = await rerank_candidates("query", rows)
    assert used is True
    assert result[0]["chunk_id"] == "b"
    assert result[0]["cross_encoder_score"] == 0.9
