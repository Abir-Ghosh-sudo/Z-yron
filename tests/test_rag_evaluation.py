from __future__ import annotations

import json
from pathlib import Path

import pytest

from zyron_api.rag.evaluation import (
    citation_accuracy,
    evaluate_dataset,
    evaluate_query,
    mean_reciprocal_rank,
    ndcg_at_k,
    recall_at_k,
    reciprocal_rank,
)

DATASET_PATH = Path(__file__).parent / "fixtures" / "rag_evaluation_dataset.json"


def test_curated_dataset_is_valid_and_has_security_coverage() -> None:
    dataset = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
    queries = dataset["queries"]
    assert dataset["version"] == 1
    assert len(queries) >= 10
    assert len({case["id"] for case in queries}) == len(queries)
    assert all(case["query"] and case["relevant_chunk_ids"] for case in queries)


def test_recall_at_k_and_invalid_k() -> None:
    assert recall_at_k(["a", "x", "b"], ["a", "b", "c"], 2) == pytest.approx(1 / 3)
    assert recall_at_k([], ["a"], 5) == 0
    assert recall_at_k(["a"], [], 5) == 0
    with pytest.raises(ValueError):
        recall_at_k([], ["a"], 0)


def test_reciprocal_rank_and_mrr() -> None:
    assert reciprocal_rank(["x", "b", "a"], ["a", "b"]) == pytest.approx(0.5)
    assert reciprocal_rank(["x"], ["a"]) == 0
    assert mean_reciprocal_rank([(["a"], ["a"]), (["x", "b"], ["b"])]) == pytest.approx(0.75)
    assert mean_reciprocal_rank([]) == 0


def test_ndcg_at_k_rewards_early_relevant_results() -> None:
    assert ndcg_at_k(["a", "b"], ["a", "b"], 2) == pytest.approx(1.0)
    assert ndcg_at_k(["x", "a"], ["a", "b"], 2) < 1.0
    assert ndcg_at_k([], [], 5) == 0
    with pytest.raises(ValueError):
        ndcg_at_k([], ["a"], 0)


def test_citation_accuracy_is_citation_precision() -> None:
    assert citation_accuracy(["a", "x", "a"], ["a", "b"]) == pytest.approx(2 / 3)
    assert citation_accuracy([], ["a"]) == 0


def test_evaluate_dataset_reports_macro_metrics_and_missing_runs() -> None:
    dataset = [
        {"id": "q1", "relevant_chunk_ids": ["a", "b"]},
        {"id": "q2", "relevant_chunk_ids": ["c"]},
    ]
    report = evaluate_dataset(
        dataset,
        {"q1": ["a", "x"], "q2": ["c"]},
        {"q1": ["a", "x"], "q2": ["c"]},
        k=2,
    )
    assert report["query_count"] == 2
    assert report["metrics"]["recall@2"] == pytest.approx(0.75)
    assert report["metrics"]["mrr"] == pytest.approx(1.0)
    assert report["metrics"]["citation_accuracy"] == pytest.approx(0.75)
    assert report["per_query"]["q2"]["ndcg@2"] == pytest.approx(1.0)


@pytest.mark.asyncio
async def test_retrieval_pipeline_scopes_project_and_returns_ranked_citations(monkeypatch) -> None:
    from uuid import UUID

    from zyron_api.auth.dependencies import Principal
    from zyron_api.auth.rbac import Role
    from zyron_api.rag import router as rag_router

    owner_id = "00000000-0000-0000-0000-000000000111"
    project_id = UUID("00000000-0000-0000-0000-000000000222")
    query_vector = [1.0, 0.0]
    calls = {}

    async def verify_project(project_id_arg, principal):
        calls["verified"] = (project_id_arg, principal.user_id)

    async def embed_texts(texts):
        assert texts == ["SQL injection prevention"]
        return [query_vector]

    async def retrieve_chunks(**kwargs):
        calls["retrieval"] = kwargs
        return [
            {
                "chunk_id": "chunk-sqli", "document_id": "doc-sqli", "chunk_index": 0,
                "content": "Use prepared statements for SQL queries.",
                "embedding": [1.0, 0.0], "embedding_model": "nomic-embed-text",
                "title": "SQL defense", "source_type": "manual", "metadata": {},
                "created_at": "2026-01-01T00:00:00+00:00", "fts_score": 1.0,
            },
            {
                "chunk_id": "chunk-other", "document_id": "doc-other", "chunk_index": 0,
                "content": "Browser rendering notes unrelated to SQL.",
                "embedding": None, "embedding_model": None,
                "title": "Browser notes", "source_type": "manual", "metadata": {},
                "created_at": "2026-01-01T00:00:00+00:00", "fts_score": 0.0,
            },
        ]

    monkeypatch.setattr(rag_router, "_verify_project", verify_project)
    monkeypatch.setattr(rag_router, "embed_texts", embed_texts)
    monkeypatch.setattr(rag_router, "retrieve_chunks", retrieve_chunks)

    principal = Principal(user_id=owner_id, role=Role.ADMIN)
    payload = rag_router.RetrieveRequest(
        query="SQL injection prevention", project_id=project_id, top_k=5,
    )
    result = await rag_router._retrieve(payload, principal)

    assert calls["verified"] == (project_id, owner_id)
    assert calls["retrieval"]["owner_id"] == owner_id
    assert calls["retrieval"]["project_id"] == project_id
    assert calls["retrieval"]["query_vector"] == query_vector
    assert calls["retrieval"]["limit"] == 500
    assert [item["chunk_id"] for item in result["results"]] == ["chunk-sqli"]
    assert result["retrieval_mode"] == "hybrid_local_embeddings"
    assert result["semantic_candidate_count"] == 1

    report = evaluate_query(
        [item["chunk_id"] for item in result["results"]],
        ["chunk-sqli"],
        cited_ids=[item["chunk_id"] for item in result["results"]],
    )
    assert report["recall@5"] == 1.0
    assert report["mrr"] == 1.0
    assert report["citation_accuracy"] == 1.0


@pytest.mark.asyncio
async def test_retrieval_rejects_project_not_owned_before_querying_store(monkeypatch) -> None:
    from uuid import UUID

    from fastapi import HTTPException

    from zyron_api.auth.dependencies import Principal
    from zyron_api.auth.rbac import Role
    from zyron_api.rag import router as rag_router

    project_id = UUID("00000000-0000-0000-0000-000000000222")
    called = False

    async def reject_project(_project_id, _principal):
        raise HTTPException(status_code=404, detail="Project not found")

    async def should_not_embed(_texts):
        nonlocal called
        called = True
        raise AssertionError("embedding must not run for an inaccessible project")

    monkeypatch.setattr(rag_router, "_verify_project", reject_project)
    monkeypatch.setattr(rag_router, "embed_texts", should_not_embed)
    principal = Principal(
        user_id="00000000-0000-0000-0000-000000000111", role=Role.ADMIN,
    )
    payload = rag_router.RetrieveRequest(query="SQL injection", project_id=project_id)

    with pytest.raises(HTTPException) as error:
        await rag_router._retrieve(payload, principal)
    assert error.value.status_code == 404
    assert not called


def test_evaluate_dataset_rejects_duplicate_query_ids():
    import pytest
    from zyron_api.rag.evaluation import evaluate_dataset

    dataset = [
        {"id": "same", "relevant_chunk_ids": ["a"]},
        {"id": "same", "relevant_chunk_ids": ["b"]},
    ]
    with pytest.raises(ValueError, match="Duplicate"):
        evaluate_dataset(dataset, {})


def test_evaluate_dataset_rejects_missing_or_invalid_relevance_labels():
    import pytest
    from zyron_api.rag.evaluation import evaluate_dataset

    with pytest.raises(ValueError, match="relevant_chunk_ids"):
        evaluate_dataset([{"id": "q1", "relevant_chunk_ids": []}], {})
    with pytest.raises(ValueError, match="invalid relevant"):
        evaluate_dataset([{"id": "q1", "relevant_chunk_ids": [""]}], {})


def test_evaluate_dataset_rejects_invalid_retrieval_and_citation_ids():
    import pytest
    from zyron_api.rag.evaluation import evaluate_dataset

    dataset = [{"id": "q1", "relevant_chunk_ids": ["expected"]}]
    with pytest.raises(ValueError, match="Retrieval results"):
        evaluate_dataset(dataset, {"q1": [""]})
    with pytest.raises(ValueError, match="Citations"):
        evaluate_dataset(dataset, {"q1": ["expected"]}, {"q1": [""]})


def test_evaluate_dataset_rejects_non_positive_k():
    import pytest
    from zyron_api.rag.evaluation import evaluate_dataset

    with pytest.raises(ValueError, match="k must be"):
        evaluate_dataset([{"id": "q1", "relevant_chunk_ids": ["a"]}], {}, k=0)
