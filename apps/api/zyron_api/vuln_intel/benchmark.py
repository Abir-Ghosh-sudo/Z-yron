"""Regression gates for retrieval quality metrics."""
from __future__ import annotations
from typing import Any
from zyron_api.rag.evaluation import evaluate_dataset
DEFAULT_THRESHOLDS = {"recall@5": 0.70, "mrr": 0.65, "ndcg@5": 0.65, "citation_accuracy": 0.90}
def run_regression_benchmark(dataset: list[dict[str, Any]], retrievals: dict[str, list[str]], citations: dict[str, list[str]] | None = None, *, thresholds: dict[str, float] | None = None) -> dict[str, Any]:
    """Return explicit pass/fail gate; missing retrievals count as zero quality."""
    report = evaluate_dataset(dataset, retrievals, citations, k=5)
    limits = {**DEFAULT_THRESHOLDS, **(thresholds or {})}
    failures = {metric: {"actual": report["metrics"].get(metric, 0.0), "minimum": minimum} for metric, minimum in limits.items() if not 0 <= minimum <= 1 or report["metrics"].get(metric, 0.0) < minimum}
    return {**report, "thresholds": limits, "passed": not failures, "failures": failures}
