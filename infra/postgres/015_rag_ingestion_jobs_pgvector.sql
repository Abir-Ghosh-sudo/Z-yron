-- Durable, owner-scoped file ingestion jobs for the security knowledge base.
CREATE TABLE IF NOT EXISTS knowledge_ingestion_jobs (
    job_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id TEXT NOT NULL,
    project_id UUID REFERENCES projects(project_id) ON DELETE CASCADE,
    filename TEXT NOT NULL CHECK (length(filename) BETWEEN 1 AND 255),
    source_type TEXT NOT NULL CHECK (source_type IN ('text', 'markdown')),
    file_bytes BYTEA,
    status TEXT NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued', 'processing', 'completed', 'failed')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 5),
    max_attempts INTEGER NOT NULL DEFAULT 3 CHECK (max_attempts BETWEEN 1 AND 5),
    available_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    locked_by TEXT,
    locked_at TIMESTAMPTZ,
    document_id UUID REFERENCES knowledge_documents(document_id) ON DELETE SET NULL,
    error_code TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK ((status = 'processing' AND locked_by IS NOT NULL AND locked_at IS NOT NULL)
        OR status <> 'processing')
);

CREATE INDEX IF NOT EXISTS idx_knowledge_ingestion_claim
    ON knowledge_ingestion_jobs (available_at, created_at)
    WHERE status IN ('queued', 'processing');
CREATE INDEX IF NOT EXISTS idx_knowledge_ingestion_owner
    ON knowledge_ingestion_jobs (owner_id, created_at DESC);

-- Optional pgvector acceleration. The API remains fully functional without the
-- extension; only 768-dimensional embeddings are indexed by this HNSW structure.
DO $migration$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = 'vector') THEN
        BEGIN
            EXECUTE 'CREATE EXTENSION IF NOT EXISTS vector';
            EXECUTE 'ALTER TABLE knowledge_chunks ADD COLUMN IF NOT EXISTS embedding_vector vector(768)';
            EXECUTE 'UPDATE knowledge_chunks SET embedding_vector = embedding::text::vector WHERE embedding IS NOT NULL AND embedding_model IS NOT NULL AND jsonb_typeof(embedding) = ''array'' AND jsonb_array_length(embedding) = 768';
            EXECUTE 'CREATE INDEX IF NOT EXISTS idx_knowledge_chunks_embedding_hnsw
                     ON knowledge_chunks USING hnsw (embedding_vector vector_cosine_ops)
                     WHERE embedding_vector IS NOT NULL';
        EXCEPTION WHEN insufficient_privilege OR undefined_file THEN
            RAISE NOTICE 'pgvector is available but cannot be installed; using lexical retrieval';
        END;
    END IF;
END
$migration$;
