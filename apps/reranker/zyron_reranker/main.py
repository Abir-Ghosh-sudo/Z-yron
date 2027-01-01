"""Isolated CPU-only local CrossEncoder service; model weights are never downloaded."""
from __future__ import annotations

import math
import os
from functools import lru_cache
from pathlib import Path

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field

app = FastAPI(title="Z-yron Local RAG Reranker", docs_url=None, redoc_url=None)


class RerankRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(min_length=2, max_length=2_000)
    documents: list[str] = Field(min_length=1, max_length=50)

    @staticmethod
    def _validate_text(value: str) -> str:
        if not value.strip() or len(value) > 12_000:
            raise ValueError("Each reranker document must contain 1..12000 characters")
        return value


class RerankResponse(BaseModel):
    scores: list[float]


@lru_cache(maxsize=1)
def _model():
    model_path = Path(os.getenv("ZYRON_RAG_CROSS_ENCODER_PATH", "/models/model"))
    if not model_path.is_dir() or not any(model_path.iterdir()):
        raise RuntimeError("LOCAL_CROSS_ENCODER_MODEL_NOT_PROVISIONED")
    try:
        import torch
        from sentence_transformers import CrossEncoder
    except ImportError as exc:
        raise RuntimeError("CROSS_ENCODER_RUNTIME_UNAVAILABLE") from exc
    threads = max(1, min(8, int(os.getenv("ZYRON_RAG_RERANKER_THREADS", "2"))))
    torch.set_num_threads(threads)
    return CrossEncoder(
        str(model_path),
        device="cpu",
        local_files_only=True,
        trust_remote_code=False,
        max_length=512,
    )


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/ready")
async def ready() -> dict[str, str]:
    try:
        _model()
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Local cross-encoder model is not ready") from exc
    return {"status": "ready"}


@app.post("/v1/rerank", response_model=RerankResponse)
async def rerank(payload: RerankRequest) -> RerankResponse:
    if any(not item.strip() or len(item) > 12_000 for item in payload.documents):
        raise HTTPException(status_code=422, detail="Invalid reranker document")
    try:
        model = _model()
        pairs = [(payload.query, item) for item in payload.documents]
        scores = model.predict(
            pairs, batch_size=8, show_progress_bar=False,
            convert_to_numpy=True,
        )
        values = [float(value) for value in scores]
        if len(values) != len(payload.documents) or any(not math.isfinite(x) for x in values):
            raise RuntimeError("Invalid cross-encoder score output")
        return RerankResponse(scores=values)
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Local cross-encoder unavailable") from exc
