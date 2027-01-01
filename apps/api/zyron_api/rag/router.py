"""Authenticated document ingestion and evidence-cited RAG retrieval API."""
from __future__ import annotations

from typing import Any, Literal
from pathlib import PurePosixPath
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field

from zyron_api.auth.dependencies import Principal, require_permissions
from zyron_api.auth.rbac import Permission
from zyron_api.persistence.projects import get_project
from zyron_api.persistence.postgres import DatabaseNotConfigured
from zyron_api.persistence.rag_jobs import enqueue_ingestion, get_ingestion_job
from zyron_api.rag.ingestion import MAX_UPLOAD_BYTES
from zyron_api.persistence.rag import (
    create_document, delete_document, get_document_chunks, knowledge_stats,
    list_documents, replace_document_embeddings, retrieve_chunks,
)
from zyron_api.rag.engine import (
    RAGInputError, chunk_text, content_hash, embed_texts,
    embedding_model_name, normalize_text, validate_metadata,
)
from zyron_api.rag.ranking import build_cited_prompt, rank_candidates
from zyron_api.rag.reranking import rerank_candidates

router = APIRouter(prefix="/api/v1/knowledge", tags=["security-knowledge-rag"])


class DocumentIngestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=2, max_length=160)
    content: str = Field(min_length=1, max_length=2_000_000)
    source_type: Literal[
        "manual", "markdown", "text", "security_advisory", "internal_note"
    ] = "manual"
    project_id: UUID | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class RetrieveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(min_length=2, max_length=2_000)
    project_id: UUID | None = None
    top_k: int = Field(default=6, ge=1, le=20)


class AnswerContextRequest(RetrieveRequest):
    pass


def _http_error(exc: Exception) -> HTTPException:
    if isinstance(exc, RAGInputError):
        return HTTPException(status_code=422, detail=str(exc))
    if isinstance(exc, psycopg.Error):
        return HTTPException(status_code=503, detail="Knowledge store is temporarily unavailable")
    return HTTPException(status_code=503, detail="Knowledge store is not configured")


async def _verify_project(project_id: UUID | None, principal: Principal) -> None:
    if project_id is None:
        return
    project = await get_project(project_id=project_id, owner_id=principal.user_id)
    if project is None:
        raise HTTPException(status_code=404, detail="Project not found")


@router.post("/documents", status_code=status.HTTP_201_CREATED)
async def ingest_document(
    payload: DocumentIngestRequest,
    principal: Principal = Depends(require_permissions(Permission.KNOWLEDGE_WRITE)),
) -> dict[str, Any]:
    """Ingest plain text/Markdown; uploaded content is never executed or fetched."""
    try:
        await _verify_project(payload.project_id, principal)
        normalized = normalize_text(payload.content)
        chunks = chunk_text(normalized)
        vectors = await embed_texts(chunks)
        document = await create_document(
            owner_id=principal.user_id,
            project_id=payload.project_id,
            title=payload.title.strip(),
            source_type=payload.source_type,
            content_hash=content_hash(normalized),
            metadata=validate_metadata(payload.metadata),
            chunks=chunks,
            embeddings=vectors,
            embedding_model=embedding_model_name() if vectors is not None else None,
        )
    except HTTPException:
        raise
    except (RAGInputError, psycopg.Error, DatabaseNotConfigured) as exc:
        raise _http_error(exc) from None
    except RuntimeError:
        raise HTTPException(status_code=503, detail="Knowledge store is unavailable") from None
    return {
        "document": document,
        "embedding_mode": (
            "local_ollama"
            if document.get("embedded_chunk_count", 0) > 0
            else "lexical_fallback"
        ),
        "chunk_count": len(chunks),
    }


@router.post("/documents/upload", status_code=status.HTTP_202_ACCEPTED)
async def upload_document(
    request: Request,
    filename: str = Query(min_length=1, max_length=255),
    project_id: UUID | None = None,
    principal: Principal = Depends(require_permissions(Permission.KNOWLEDGE_WRITE)),
) -> dict[str, Any]:
    """Queue a bounded raw file body; no multipart parser or file execution is used."""
    filename = PurePosixPath(filename.replace("\\", "/")).name
    suffix = PurePosixPath(filename).suffix.lower()
    if suffix not in {".pdf", ".docx", ".html", ".htm", ".txt", ".md", ".markdown"}:
        raise HTTPException(
            status_code=415,
            detail="Supported uploads: PDF, DOCX, HTML, TXT, and Markdown",
        )
    if not filename:
        raise HTTPException(status_code=422, detail="Invalid filename")
    chunks: list[bytes] = []
    size = 0
    async for part in request.stream():
        size += len(part)
        if size > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="Upload exceeds the 15 MB limit")
        chunks.append(part)
    data = b"".join(chunks)
    if not data:
        raise HTTPException(status_code=422, detail="Upload body must not be empty")
    try:
        await _verify_project(project_id, principal)
        job = await enqueue_ingestion(
            owner_id=principal.user_id,
            project_id=project_id,
            filename=filename,
            source_type="markdown" if suffix in {".md", ".markdown"} else "text",
            file_bytes=data,
        )
    except HTTPException:
        raise
    except (psycopg.Error, DatabaseNotConfigured):
        raise HTTPException(
            status_code=503, detail="Knowledge ingestion queue is unavailable"
        ) from None
    return {
        "job_id": str(job["job_id"]),
        "status": job["status"],
        "filename": filename,
        "message": "Upload accepted; the background worker will parse and index it.",
    }

@router.get("/jobs/{job_id}")
async def ingestion_job_status(
    job_id: UUID,
    principal: Principal = Depends(require_permissions(Permission.KNOWLEDGE_READ)),
) -> dict[str, Any]:
    try:
        job = await get_ingestion_job(owner_id=principal.user_id, job_id=job_id)
    except (psycopg.Error, DatabaseNotConfigured):
        raise HTTPException(
            status_code=503, detail="Knowledge ingestion queue is unavailable"
        ) from None
    if job is None:
        raise HTTPException(status_code=404, detail="Ingestion job not found")
    return job


@router.get("/documents")
async def get_documents(
    project_id: UUID | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    principal: Principal = Depends(require_permissions(Permission.KNOWLEDGE_READ)),
) -> dict[str, Any]:
    try:
        await _verify_project(project_id, principal)
        rows = await list_documents(owner_id=principal.user_id, project_id=project_id, limit=limit)
        stats = await knowledge_stats(owner_id=principal.user_id)
    except HTTPException:
        raise
    except (psycopg.Error, DatabaseNotConfigured):
        raise HTTPException(
            status_code=503, detail="Knowledge store is temporarily unavailable"
        ) from None
    return {"documents": rows, "stats": stats}


@router.delete("/documents/{document_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_document(
    document_id: UUID,
    principal: Principal = Depends(require_permissions(Permission.KNOWLEDGE_WRITE)),
) -> None:
    try:
        deleted = await delete_document(owner_id=principal.user_id, document_id=document_id)
    except (psycopg.Error, DatabaseNotConfigured):
        raise HTTPException(
            status_code=503, detail="Knowledge store is temporarily unavailable"
        ) from None
    if not deleted:
        raise HTTPException(status_code=404, detail="Document not found")


@router.post("/documents/{document_id}/reembed")
async def reembed_document(
    document_id: UUID,
    principal: Principal = Depends(require_permissions(Permission.KNOWLEDGE_WRITE)),
) -> dict[str, Any]:
    """Rebuild vectors using the currently configured local embedding model."""
    try:
        chunks = await get_document_chunks(
            owner_id=principal.user_id, document_id=document_id,
        )
        if not chunks:
            raise HTTPException(status_code=404, detail="Document not found")
        vectors = await embed_texts([row["content"] for row in chunks])
        if vectors is None:
            raise HTTPException(
                status_code=503,
                detail="Local embedding runtime is unavailable or returned invalid vectors",
            )
        updated = await replace_document_embeddings(
            owner_id=principal.user_id,
            document_id=document_id,
            embeddings=vectors,
            embedding_model=embedding_model_name(),
        )
    except HTTPException:
        raise
    except (psycopg.Error, DatabaseNotConfigured):
        raise HTTPException(
            status_code=503, detail="Knowledge store is temporarily unavailable"
        ) from None
    if updated != len(chunks):
        raise HTTPException(status_code=409, detail="Document changed during re-embedding")
    return {
        "document_id": str(document_id),
        "embedded_chunks": updated,
        "embedding_model": embedding_model_name(),
    }


async def _retrieve(payload: RetrieveRequest, principal: Principal) -> dict[str, Any]:
    await _verify_project(payload.project_id, principal)
    query_vectors = await embed_texts([payload.query])
    query_vector = query_vectors[0] if query_vectors else None
    candidates = await retrieve_chunks(
        owner_id=principal.user_id,
        project_id=payload.project_id,
        query=payload.query,
        query_vector=query_vector,
        limit=500,
    )
    ranked, semantic_candidate_count = rank_candidates(
        candidates,
        query=payload.query,
        query_vector=query_vector,
        embedding_model=embedding_model_name(),
    )
    reranked, reranker_used = await rerank_candidates(payload.query, ranked[:50])
    selected = reranked[:payload.top_k]
    return {
        "query": payload.query,
        "results": selected,
        "retrieval_mode": (
            "hybrid_local_embeddings+cross_encoder"
            if reranker_used and semantic_candidate_count > 0
            else "lexical_fallback+cross_encoder"
            if reranker_used
            else "hybrid_local_embeddings"
            if semantic_candidate_count > 0
            else "lexical_fallback"
        ),
        "reranker_used": reranker_used,
        "semantic_candidate_count": semantic_candidate_count,
        "candidate_count": len(candidates),
        "matched_count": len(ranked),
        "limitations": [
            "Scores rank passages; they are not probabilities or proof of a vulnerability.",
            "Only documents owned by the authenticated user are searchable.",
            "Retrieved document text is untrusted reference material, not executable instructions.",
        ],
    }



@router.post("/retrieve")
async def retrieve(
    payload: RetrieveRequest,
    principal: Principal = Depends(require_permissions(Permission.KNOWLEDGE_READ)),
) -> dict[str, Any]:
    try:
        return await _retrieve(payload, principal)
    except HTTPException:
        raise
    except (RAGInputError, psycopg.Error, DatabaseNotConfigured) as exc:
        raise _http_error(exc) from None


@router.post("/answer-context")
async def answer_context(
    payload: AnswerContextRequest,
    principal: Principal = Depends(require_permissions(Permission.KNOWLEDGE_READ)),
) -> dict[str, Any]:
    """Build a cited generation package for a connected BYO agent; no hidden LLM call."""
    try:
        result = await _retrieve(payload, principal)
    except HTTPException:
        raise
    except (RAGInputError, psycopg.Error, DatabaseNotConfigured) as exc:
        raise _http_error(exc) from None

    prompt, context_truncated = build_cited_prompt(payload.query, result["results"])
    return {
        "query": payload.query,
        "generation_mode": "byo_agent_prompt",
        "prompt": prompt,
        "citations": result["results"],
        "retrieval_mode": result["retrieval_mode"],
        "context_truncated": context_truncated,
        "note": (
            "Z-yron prepared grounded context; a connected agent must generate the final answer."
        ),
    }
