-- Track the embedding model per chunk to prevent invalid cross-model cosine comparisons.
ALTER TABLE knowledge_chunks
    ADD COLUMN IF NOT EXISTS embedding_model TEXT;

UPDATE knowledge_chunks
SET embedding_model = 'nomic-embed-text'
WHERE embedding IS NOT NULL AND embedding_model IS NULL;

ALTER TABLE knowledge_chunks
    ADD CONSTRAINT knowledge_chunks_embedding_model_consistency
    CHECK ((embedding IS NULL AND embedding_model IS NULL)
        OR (embedding IS NOT NULL AND embedding_model IS NOT NULL));
