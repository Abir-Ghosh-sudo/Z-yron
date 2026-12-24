"""Owner-isolated persistence for RAG documents and searchable chunks."""
from __future__ import annotations

import json
import os
from typing import Any
from uuid import UUID

from zyron_api.persistence.db_pool import connection

_DOCUMENT_COLUMNS = """
    document_id, owner_id, project_id, title, source_type, content_hash,
    metadata, chunk_count, created_at, updated_at
"""


async def create_document(
    *, owner_id: str, project_id: UUID | None, title: str, source_type: str,
    content_hash: str, metadata: dict[str, object], chunks: list[str],
    embeddings: list[list[float]] | None, embedding_model: str | None,
) -> dict[str, Any]:
    """Persist a document and all chunks atomically; duplicate content is idempotent."""
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                f"""
                INSERT INTO knowledge_documents
                    (owner_id, project_id, title, source_type, content_hash, metadata, chunk_count)
                VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s)
                ON CONFLICT (owner_id, content_hash) DO NOTHING
                RETURNING {_DOCUMENT_COLUMNS}
                """,
                (owner_id, project_id, title, source_type, content_hash,
                 json.dumps(metadata), len(chunks)),
            )
            document = await cursor.fetchone()
            if document is None:
                await cursor.execute(
                    f"SELECT {_DOCUMENT_COLUMNS}, "
                    "(SELECT COUNT(*) FROM knowledge_chunks c "
                    "WHERE c.document_id = knowledge_documents.document_id "
                    "AND c.embedding IS NOT NULL) AS embedded_chunk_count "
                    "FROM knowledge_documents WHERE owner_id = %s AND content_hash = %s",
                    (owner_id, content_hash),
                )
                existing = await cursor.fetchone()
                if existing is None:
                    raise RuntimeError("Document idempotency conflict could not be resolved")
                return {**dict(existing), "duplicate": True}

            document_id = document["document_id"]
            await cursor.execute(
                """
                SELECT EXISTS (
                    SELECT 1 FROM information_schema.columns
                    WHERE table_schema = current_schema()
                      AND table_name = 'knowledge_chunks'
                      AND column_name = 'embedding_vector'
                )
                """
            )
            has_vector_index = bool((await cursor.fetchone())["exists"])
            if has_vector_index:
                rows = [
                    (
                        document_id, index, chunk,
                        json.dumps(embeddings[index]) if embeddings is not None else None,
                        embedding_model if embeddings is not None else None,
                        json.dumps(embeddings[index])
                        if embeddings is not None and len(embeddings[index]) == 768 else None,
                    )
                    for index, chunk in enumerate(chunks)
                ]
                await cursor.executemany(
                    """
                    INSERT INTO knowledge_chunks
                        (document_id, chunk_index, content, embedding, embedding_model, embedding_vector)
                    VALUES (%s, %s, %s, %s::jsonb, %s, %s::vector)
                    """,
                    rows,
                )
            else:
                rows = [
                    (
                        document_id, index, chunk,
                        json.dumps(embeddings[index]) if embeddings is not None else None,
                        embedding_model if embeddings is not None else None,
                    )
                    for index, chunk in enumerate(chunks)
                ]
                await cursor.executemany(
                    """
                    INSERT INTO knowledge_chunks
                        (document_id, chunk_index, content, embedding, embedding_model)
                    VALUES (%s, %s, %s, %s::jsonb, %s)
                    """,
                    rows,
                )
            return {
                **dict(document), "duplicate": False,
                "embedded_chunk_count": len(embeddings or []),
            }


async def list_documents(
    *, owner_id: str, project_id: UUID | None, limit: int,
) -> list[dict[str, Any]]:
    query = f"""
        SELECT {_DOCUMENT_COLUMNS}
        FROM knowledge_documents
        WHERE owner_id = %s AND (%s::uuid IS NULL OR project_id = %s)
        ORDER BY created_at DESC LIMIT %s
    """
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (owner_id, project_id, project_id, limit))
            return [dict(row) for row in await cursor.fetchall()]


async def delete_document(*, owner_id: str, document_id: UUID) -> bool:
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                "DELETE FROM knowledge_documents WHERE document_id = %s AND owner_id = %s",
                (document_id, owner_id),
            )
            return cursor.rowcount == 1


async def retrieve_chunks(
    *, owner_id: str, project_id: UUID | None, query: str, limit: int,
    query_vector: list[float] | None = None,
) -> list[dict[str, Any]]:
    """Merge bounded lexical and optional HNSW candidates under owner/project scope."""
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                SELECT c.chunk_id, c.document_id, c.chunk_index, c.content,
                       c.embedding, c.embedding_model, d.title, d.source_type,
                       d.metadata, d.project_id, d.created_at,
                       ts_rank(c.search_vector, plainto_tsquery('simple', %s)) AS fts_score
                FROM knowledge_chunks c
                JOIN knowledge_documents d ON d.document_id = c.document_id
                WHERE d.owner_id = %s AND (%s::uuid IS NULL OR d.project_id = %s)
                ORDER BY fts_score DESC, d.created_at DESC, c.chunk_index ASC
                LIMIT %s
                """,
                (query, owner_id, project_id, project_id, min(limit, 500)),
            )
            lexical_rows = await cursor.fetchall()
            merged = {row["chunk_id"]: dict(row) for row in lexical_rows}

            if query_vector is not None and len(query_vector) == 768:
                await cursor.execute(
                    """
                    SELECT EXISTS (
                        SELECT 1 FROM information_schema.columns
                        WHERE table_schema = current_schema()
                          AND table_name = 'knowledge_chunks'
                          AND column_name = 'embedding_vector'
                    )
                    """
                )
                has_vector_index = bool((await cursor.fetchone())["exists"])
                if has_vector_index:
                    vector_literal = "[" + ",".join(format(value, ".9g") for value in query_vector) + "]"
                    await cursor.execute(
                        """
                        SELECT c.chunk_id, c.document_id, c.chunk_index, c.content,
                               c.embedding, c.embedding_model, d.title, d.source_type,
                               d.metadata, d.project_id, d.created_at,
                               c.embedding_vector <=> %s::vector AS vector_distance
                        FROM knowledge_chunks c
                        JOIN knowledge_documents d ON d.document_id = c.document_id
                        WHERE d.owner_id = %s
                          AND (%s::uuid IS NULL OR d.project_id = %s)
                          AND c.embedding_vector IS NOT NULL
                          AND c.embedding_model = %s
                        ORDER BY c.embedding_vector <=> %s::vector
                        LIMIT %s
                        """,
                        (
                            vector_literal, owner_id, project_id, project_id,
                            os.getenv("ZYRON_RAG_EMBEDDING_MODEL", "nomic-embed-text").strip(),
                            vector_literal, min(limit, 500),
                        ),
                    )
                    for row in await cursor.fetchall():
                        merged[row["chunk_id"]] = dict(row)
            return list(merged.values())


async def knowledge_stats(*, owner_id: str) -> dict[str, int]:
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(
                """
                SELECT COUNT(DISTINCT d.document_id) AS documents,
                       COUNT(c.chunk_id) AS chunks,
                       COUNT(c.embedding) AS embedded_chunks
                FROM knowledge_documents d
                LEFT JOIN knowledge_chunks c ON c.document_id = d.document_id
                WHERE d.owner_id = %s
                """,
                (owner_id,),
            )
            row = await cursor.fetchone()
            return {key: int(value) for key, value in row.items()}



async def get_document_chunks(
    *, owner_id: str, document_id: UUID,
) -> list[dict[str, Any]]:
    """Return source chunks only when the parent document belongs to this owner."""
    query = """
        SELECT c.chunk_id, c.content
        FROM knowledge_chunks c
        JOIN knowledge_documents d ON d.document_id = c.document_id
        WHERE d.document_id = %s AND d.owner_id = %s
        ORDER BY c.chunk_index ASC
    """
    async with connection() as conn:
        async with conn.cursor() as cursor:
            await cursor.execute(query, (document_id, owner_id))
            return [dict(row) for row in await cursor.fetchall()]


async def replace_document_embeddings(
    *, owner_id: str, document_id: UUID, embeddings: list[list[float]],
    embedding_model: str,
) -> int:
    """Replace vectors atomically while holding one owner-scoped transaction."""
    import math

    if not embedding_model or len(embedding_model) > 120:
        raise ValueError("embedding_model must be a bounded non-empty identifier")
    if not embeddings or any(
        not isinstance(vector, list)
        or not 8 <= len(vector) <= 4096
        or any(
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            for value in vector
        )
        for vector in embeddings
    ):
        raise ValueError("embeddings must contain finite, bounded numeric vectors")
    dimensions = {len(vector) for vector in embeddings}
    if len(dimensions) != 1:
        raise ValueError("all embedding vectors must have the same dimensions")

    async with connection() as conn:
        async with conn.cursor() as cursor:
            # Read and write under the same transaction so a concurrent delete or
            # ownership change cannot leave a partially re-embedded document.
            await cursor.execute(
                """
                SELECT c.chunk_id
                FROM knowledge_chunks c
                JOIN knowledge_documents d ON d.document_id = c.document_id
                WHERE d.document_id = %s AND d.owner_id = %s
                ORDER BY c.chunk_index ASC
                FOR UPDATE OF c, d
                """,
                (document_id, owner_id),
            )
            chunks = await cursor.fetchall()
            if not chunks or len(chunks) != len(embeddings):
                return 0

            await cursor.execute(
                """
                SELECT EXISTS (
                    SELECT 1 FROM information_schema.columns
                    WHERE table_schema = current_schema()
                      AND table_name = 'knowledge_chunks'
                      AND column_name = 'embedding_vector'
                )
                """
            )
            has_vector_index = bool((await cursor.fetchone())["exists"])
            if has_vector_index:
                await cursor.executemany(
                    """
                    UPDATE knowledge_chunks c
                    SET embedding = %s::jsonb, embedding_model = %s,
                        embedding_vector = %s::vector
                    WHERE c.chunk_id = %s
                    """,
                    [
                        (
                            json.dumps(vector, allow_nan=False),
                            embedding_model,
                            json.dumps(vector, allow_nan=False) if len(vector) == 768 else None,
                            chunk["chunk_id"],
                        )
                        for chunk, vector in zip(chunks, embeddings, strict=True)
                    ],
                )
            else:
                await cursor.executemany(
                    """
                    UPDATE knowledge_chunks
                    SET embedding = %s::jsonb, embedding_model = %s
                    WHERE chunk_id = %s
                    """,
                    [
                        (
                            json.dumps(vector, allow_nan=False),
                            embedding_model,
                            chunk["chunk_id"],
                        )
                        for chunk, vector in zip(chunks, embeddings, strict=True)
                    ],
                )

            await cursor.execute(
                """
                SELECT COUNT(*) AS updated_count
                FROM knowledge_chunks c
                JOIN knowledge_documents d ON d.document_id = c.document_id
                WHERE d.document_id = %s AND d.owner_id = %s
                  AND c.embedding_model = %s AND c.embedding IS NOT NULL
                """,
                (document_id, owner_id, embedding_model),
            )
            updated_count = int((await cursor.fetchone())["updated_count"])
            if updated_count != len(chunks):
                raise RuntimeError("RAG re-embedding did not update every source chunk")
            return updated_count
