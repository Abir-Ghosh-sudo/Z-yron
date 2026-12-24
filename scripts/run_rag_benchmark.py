from __future__ import annotations

import json
from pathlib import Path

from zyron_api.rag.evaluation import evaluate_dataset
from zyron_api.rag.ranking import rank_candidates
from zyron_api.vuln_intel.benchmark import run_regression_benchmark

ROOT = Path(__file__).resolve().parents[1]
DATASET = json.loads((ROOT / "tests/fixtures/rag_evaluation_dataset.json").read_text(encoding="utf-8"))
CORPUS = json.loads((ROOT / "tests/fixtures/rag_benchmark_corpus.json").read_text(encoding="utf-8"))

rows = [
    {
        "chunk_id": item["id"],
        "document_id": "fixture-security-knowledge",
        "chunk_index": index,
        "content": item["text"],
        "embedding": None,
        "embedding_model": None,
        "title": "Synthetic security knowledge fixture",
        "source_type": "benchmark",
        "metadata": {},
        "created_at": "2026-01-01T00:00:00+00:00",
        "fts_score": 0.0,
    }
    for index, item in enumerate(CORPUS["chunks"])
]
retrievals = {}
citations = {}
for case in DATASET["queries"]:
    ranked, _ = rank_candidates(
        rows,
        query=case["query"],
        query_vector=None,
        embedding_model="benchmark-no-embeddings",
    )
    top = ranked[:5]
    # RRF scores are ranking signals, not probabilities. Drop weak tail matches
    # relative to the best candidate so citations stay focused on evidence.
    cutoff = top[0]["score"] * 0.90 if top else 0.0
    retrieved = [item["chunk_id"] for item in top if item["score"] >= cutoff]
    retrievals[case["id"]] = retrieved
    citations[case["id"]] = retrieved

report = run_regression_benchmark(DATASET["queries"], retrievals, citations)
print(json.dumps(report, indent=2, sort_keys=True))
if not report["passed"]:
    raise SystemExit(1)
