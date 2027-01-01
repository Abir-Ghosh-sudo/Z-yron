from __future__ import annotations

from fastapi.testclient import TestClient

from zyron_reranker.main import app


def test_reranker_health_is_available_without_model():
    response = TestClient(app).get("/health")
    assert response.status_code == 200


def test_reranker_rejects_empty_or_oversized_payload():
    client = TestClient(app)
    response = client.post("/v1/rerank", json={"query": "x", "documents": [""]})
    assert response.status_code == 422
    response = client.post("/v1/rerank", json={"query": "a valid query", "documents": ["x"] * 51})
    assert response.status_code == 422
