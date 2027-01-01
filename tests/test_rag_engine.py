from __future__ import annotations

import asyncio

import pytest

from zyron_api.rag.engine import (
    RAGInputError, chunk_text, content_hash, cosine_similarity, embed_texts,
    lexical_score, normalize_text, validate_metadata,
)


def test_chunk_text_is_bounded_and_overlapping() -> None:
    source = ("A paragraph about SQL injection and parameterized queries.\n\n" * 50)
    chunks = chunk_text(source)
    assert len(chunks) > 1
    assert all(0 < len(chunk) <= 1200 for chunk in chunks)
    assert any(
        set(chunks[index].split()) & set(chunks[index + 1].split())
        for index in range(len(chunks) - 1)
    )


def test_chunk_text_rejects_empty_and_oversized_content() -> None:
    with pytest.raises(RAGInputError):
        chunk_text(" \n ")
    with pytest.raises(RAGInputError):
        chunk_text("x" * 2_000_001)


def test_content_hash_is_stable_and_normalization_removes_nul() -> None:
    assert normalize_text("a\r\nb\x00") == "a\nb"
    assert content_hash("same") == content_hash("same")


def test_lexical_retrieval_prefers_matching_security_terms() -> None:
    assert lexical_score("SQL injection", "SQL injection prevention with parameterized queries") > 0
    assert lexical_score("SQL injection", "TLS certificate rotation") == 0


def test_cosine_similarity_handles_dimensions_and_zero_vectors() -> None:
    assert cosine_similarity([1.0, 0.0], [1.0, 0.0]) == pytest.approx(1.0)
    assert cosine_similarity([1.0, 0.0], [0.0, 1.0]) == pytest.approx(0.0)
    assert cosine_similarity([1.0], [1.0, 0.0]) == 0.0
    assert cosine_similarity([0.0, 0.0], [1.0, 1.0]) == 0.0


def test_metadata_accepts_only_bounded_scalar_values() -> None:
    assert validate_metadata({"category": "injection", "verified": True}) == {
        "category": "injection", "verified": True,
    }
    with pytest.raises(RAGInputError):
        validate_metadata({"nested": {"secret": "value"}})
    with pytest.raises(RAGInputError):
        validate_metadata({"bad key": "value"})


def test_remote_embedding_endpoint_is_rejected(monkeypatch) -> None:
    monkeypatch.setenv("ZYRON_RAG_OLLAMA_URL", "https://example.com")
    with pytest.raises(RAGInputError):
        asyncio.run(embed_texts(["security context"]))


def test_unavailable_local_embedding_runtime_uses_explicit_lexical_fallback(monkeypatch) -> None:
    monkeypatch.setenv("ZYRON_RAG_OLLAMA_URL", "http://127.0.0.1:1")
    assert asyncio.run(embed_texts(["security context"])) is None


def test_rag_routes_are_registered_and_roles_are_server_authorized() -> None:
    from zyron_api.auth.rbac import Permission, Role, has_permissions
    from zyron_api.main import app

    paths = set(app.openapi()["paths"])
    assert "/api/v1/knowledge/documents" in paths
    assert "/api/v1/knowledge/retrieve" in paths
    assert "/api/v1/knowledge/documents/{document_id}/reembed" in paths
    assert "/api/v1/knowledge/answer-context" in paths
    assert has_permissions(Role.ANALYST, {Permission.KNOWLEDGE_READ, Permission.KNOWLEDGE_WRITE})
    assert has_permissions(Role.VIEWER, {Permission.KNOWLEDGE_READ})
    assert not has_permissions(Role.VIEWER, {Permission.KNOWLEDGE_WRITE})



def test_embedding_model_identity_is_explicit(monkeypatch) -> None:
    from zyron_api.rag.engine import embedding_model_name

    monkeypatch.setenv("ZYRON_RAG_EMBEDDING_MODEL", "custom-local-embedder")
    assert embedding_model_name() == "custom-local-embedder"


def test_compose_ollama_service_is_an_allowed_local_embedding_runtime(monkeypatch) -> None:
    from zyron_api.rag.engine import _local_embedding_url

    monkeypatch.setenv("ZYRON_RAG_OLLAMA_URL", "http://ollama:11434")
    assert _local_embedding_url() == "http://ollama:11434/api/embed"


@pytest.mark.parametrize("url", [
    "https://ollama:11434",
    "http://ollama.evil.example:11434",
    "http://user:pass@ollama:11434",
    "http://ollama:11434/proxy",
    "http://ollama:11434/?target=127.0.0.1",
])
def test_embedding_runtime_rejects_noncanonical_compose_urls(monkeypatch, url) -> None:
    from zyron_api.rag.engine import _local_embedding_url

    monkeypatch.setenv("ZYRON_RAG_OLLAMA_URL", url)
    with pytest.raises(RAGInputError):
        _local_embedding_url()
