"""Deterministic retrieval and citation metrics for the curated RAG evaluation set."""
from __future__ import annotations

import math
from collections.abc import Iterable, Sequence
from typing import Any


def _relevant_ids(values: Iterable[str]) -> set[str]:
    return {str(value) for value in values}


def recall_at_k(retrieved_ids: Sequence[str], relevant_ids: Iterable[str], k: int) -> float:
    """Fraction of known relevant chunks present in the first k retrieved results."""
    if k < 1:
        raise ValueError("k must be >= 1")
    relevant = _relevant_ids(relevant_ids)
    if not relevant:
        return 0.0
    return len(set(retrieved_ids[:k]) & relevant) / len(relevant)


def reciprocal_rank(retrieved_ids: Sequence[str], relevant_ids: Iterable[str]) -> float:
    """Return reciprocal rank of the first relevant result, or zero when absent."""
    relevant = _relevant_ids(relevant_ids)
    if not relevant:
        return 0.0
    return next(
        (1.0 / rank for rank, chunk_id in enumerate(retrieved_ids, start=1) if chunk_id in relevant),
        0.0,
    )


def mean_reciprocal_rank(
    runs: Sequence[tuple[Sequence[str], Iterable[str]]],
) -> float:
    """Average reciprocal rank across queries; empty evaluation sets score zero."""
    if not runs:
        return 0.0
    return sum(reciprocal_rank(retrieved, relevant) for retrieved, relevant in runs) / len(runs)


def ndcg_at_k(retrieved_ids: Sequence[str], relevant_ids: Iterable[str], k: int) -> float:
    """Binary-relevance normalized discounted cumulative gain at k."""
    if k < 1:
        raise ValueError("k must be >= 1")
    relevant = _relevant_ids(relevant_ids)
    if not relevant:
        return 0.0
    dcg = sum(
        1.0 / math.log2(rank + 1)
        for rank, chunk_id in enumerate(retrieved_ids[:k], start=1)
        if chunk_id in relevant
    )
    ideal_count = min(len(relevant), k)
    ideal = sum(1.0 / math.log2(rank + 1) for rank in range(1, ideal_count + 1))
    return dcg / ideal if ideal else 0.0


def citation_accuracy(cited_ids: Sequence[str], relevant_ids: Iterable[str]) -> float:
    """Precision of cited chunk IDs against the query's adjudicated relevant sources."""
    relevant = _relevant_ids(relevant_ids)
    if not cited_ids:
        return 0.0
    return sum(chunk_id in relevant for chunk_id in cited_ids) / len(cited_ids)


def evaluate_query(
    retrieved_ids: Sequence[str],
    relevant_ids: Iterable[str],
    *,
    k: int = 5,
    cited_ids: Sequence[str] | None = None,
) -> dict[str, float]:
    relevant = list(_relevant_ids(relevant_ids))
    return {
        f"recall@{k}": recall_at_k(retrieved_ids, relevant, k),
        "mrr": reciprocal_rank(retrieved_ids, relevant),
        f"ndcg@{k}": ndcg_at_k(retrieved_ids, relevant, k),
        "citation_accuracy": citation_accuracy(cited_ids or [], relevant),
    }


def evaluate_dataset(
    dataset: Sequence[dict[str, Any]],
    retrievals: dict[str, Sequence[str]],
    citations: dict[str, Sequence[str]] | None = None,
    *,
    k: int = 5,
) -> dict[str, Any]:
    """Evaluate named query runs against the curated dataset with macro averages."""
    if k < 1:
        raise ValueError("k must be >= 1")
    citations = citations or {}
    per_query: dict[str, dict[str, float]] = {}
    seen_ids: set[str] = set()
    for case in dataset:
        if not isinstance(case, dict):
            raise ValueError("Each evaluation case must be an object")
        query_id = case.get("id")
        relevant_ids = case.get("relevant_chunk_ids")
        if not isinstance(query_id, str) or not query_id.strip():
            raise ValueError("Each evaluation case requires a non-empty string id")
        if query_id in seen_ids:
            raise ValueError(f"Duplicate evaluation case id: {query_id}")
        seen_ids.add(query_id)
        if not isinstance(relevant_ids, list) or not relevant_ids:
            raise ValueError(f"Evaluation case {query_id} requires relevant_chunk_ids")
        if any(not isinstance(value, str) or not value.strip() for value in relevant_ids):
            raise ValueError(f"Evaluation case {query_id} contains an invalid relevant chunk id")
        retrieved = retrievals.get(query_id, [])
        cited = citations.get(query_id, [])
        if not isinstance(retrieved, (list, tuple)) or any(not isinstance(value, str) or not value.strip() for value in retrieved):
            raise ValueError(f"Retrieval results for {query_id} must be non-empty string ids")
        if not isinstance(cited, (list, tuple)) or any(not isinstance(value, str) or not value.strip() for value in cited):
            raise ValueError(f"Citations for {query_id} must be non-empty string ids")
        per_query[query_id] = evaluate_query(
            retrieved,
            relevant_ids,
            k=k,
            cited_ids=cited,
        )
    metric_names = (f"recall@{k}", "mrr", f"ndcg@{k}", "citation_accuracy")
    count = len(per_query)
    averages = {
        metric: (
            sum(scores[metric] for scores in per_query.values()) / count
            if count else 0.0
        )
        for metric in metric_names
    }
    return {"query_count": count, "k": k, "metrics": averages, "per_query": per_query}
