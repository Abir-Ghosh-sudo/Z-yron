"""Document normalization, bounded chunking and optional local embedding support.

Embeddings use a local Ollama-compatible runtime only. Loopback endpoints and the
explicit Docker Compose service name are accepted; arbitrary remote hosts are rejected.
If the runtime is unavailable, retrieval explicitly falls back to lexical ranking.
"""
from __future__ import annotations

import hashlib
import math
import os
import re
from collections import Counter
from urllib.parse import urlparse

import httpx

_MAX_DOCUMENT_CHARS = 2_000_000
_MAX_CHUNKS = 1_000
_CHUNK_CHARS = 1_200
_CHUNK_OVERLAP = 180
_TOKEN = re.compile(r"[a-zA-Z0-9_./:-]{2,}")


class RAGInputError(ValueError):
    """Raised when a document or retrieval request exceeds safe bounds."""


def normalize_text(value: str) -> str:
    """Normalize line endings and remove NULs without changing source semantics."""
    return value.replace("\x00", "").replace("\r\n", "\n").replace("\r", "\n").strip()


def content_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def chunk_text(value: str) -> list[str]:
    """Split text into overlapping bounded chunks, preferring paragraph boundaries."""
    text = normalize_text(value)
    if not text:
        raise RAGInputError("Document content must not be empty")
    if len(text) > _MAX_DOCUMENT_CHARS:
        raise RAGInputError("Document exceeds the 2 MB text limit")

    chunks: list[str] = []
    start = 0
    while start < len(text):
        end = min(start + _CHUNK_CHARS, len(text))
        if end < len(text):
            boundary = max(text.rfind("\n\n", start, end), text.rfind(". ", start, end))
            if boundary > start + (_CHUNK_CHARS // 2):
                end = boundary + (2 if text[boundary:boundary + 2] == ". " else 0)
        part = text[start:end].strip()
        if part:
            chunks.append(part)
        if end >= len(text):
            break
        start = max(start + 1, end - _CHUNK_OVERLAP)
        if len(chunks) > _MAX_CHUNKS:
            raise RAGInputError("Document creates too many chunks")
    return chunks


def tokenize(value: str) -> list[str]:
    return [token.lower() for token in _TOKEN.findall(value)]


def lexical_score(query: str, text: str) -> float:
    """Small BM25-inspired term score used as a transparent lexical fallback."""
    query_terms = set(tokenize(query))
    if not query_terms:
        return 0.0
    terms = tokenize(text)
    if not terms:
        return 0.0
    counts = Counter(terms)
    length_norm = 1.0 + math.log1p(len(terms)) / 5.0
    return sum((1.0 + math.log1p(counts[t])) / length_norm for t in query_terms if t in counts)


def cosine_similarity(left: list[float], right: list[float]) -> float:
    if not left or len(left) != len(right):
        return 0.0
    dot = sum(a * b for a, b in zip(left, right, strict=True))
    left_norm = math.sqrt(sum(a * a for a in left))
    right_norm = math.sqrt(sum(b * b for b in right))
    if left_norm == 0 or right_norm == 0:
        return 0.0
    return dot / (left_norm * right_norm)


def embedding_model_name() -> str:
    return os.getenv("ZYRON_RAG_EMBEDDING_MODEL", "nomic-embed-text").strip()


def _local_embedding_url() -> str:
    base = os.getenv("ZYRON_RAG_OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
    parsed = urlparse(base)
    try:
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise RAGInputError("Invalid local embedding runtime URL") from exc
    loopback = hostname in {"127.0.0.1", "localhost", "::1"}
    compose_service = hostname == "ollama" and port in {None, 11434}
    if (
        parsed.scheme != "http"
        or not (loopback or compose_service)
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise RAGInputError(
            "RAG embedding runtime must be loopback or the internal Compose ollama service"
        )
    return base + "/api/embed"


async def embed_texts(texts: list[str]) -> list[list[float]] | None:
    """Return local Ollama embeddings in bounded batches, or None if unavailable."""
    if not texts:
        return []
    model = embedding_model_name()
    if not model or len(model) > 120:
        raise RAGInputError("Invalid local embedding model name")
    validated: list[list[float]] = []
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(45.0, connect=2.0)) as client:
            for offset in range(0, len(texts), 32):
                batch = texts[offset:offset + 32]
                response = await client.post(
                    _local_embedding_url(),
                    json={"model": model, "input": batch},
                )
                response.raise_for_status()
                payload = response.json()
                vectors = payload.get("embeddings") if isinstance(payload, dict) else None
                if not isinstance(vectors, list) or len(vectors) != len(batch):
                    return None
                batch_vectors: list[list[float]] = []
                for vector in vectors:
                    if not isinstance(vector, list) or not 8 <= len(vector) <= 4096:
                        return None
                    if any(
                        not isinstance(value, (int, float)) or not math.isfinite(value)
                        for value in vector
                    ):
                        return None
                    batch_vectors.append([float(value) for value in vector])
                if len({len(vector) for vector in batch_vectors}) != 1:
                    return None
                if validated and len(batch_vectors[0]) != len(validated[0]):
                    return None
                validated.extend(batch_vectors)
    except RAGInputError:
        raise
    except (httpx.HTTPError, OSError, ValueError):
        return None
    return validated if len(validated) == len(texts) else None


def validate_metadata(metadata: dict[str, object]) -> dict[str, object]:
    if len(metadata) > 24:
        raise RAGInputError("Metadata supports at most 24 fields")
    clean: dict[str, object] = {}
    for key, value in metadata.items():
        if not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.-]{0,63}", key):
            raise RAGInputError("Metadata keys must be simple identifiers")
        if isinstance(value, (str, int, float, bool)) or value is None:
            if isinstance(value, str) and len(value) > 500:
                raise RAGInputError("Metadata string values are limited to 500 characters")
            clean[key] = value
        else:
            raise RAGInputError("Metadata values must be scalar")
    return clean
