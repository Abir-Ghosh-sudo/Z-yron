-- Track the embedding model per chunk to prevent invalid cross-model cosine comparisons.
ALTER TABLE knowledge_chunks
    ADD COLUMN IF NOT EXISTS embedding_model TEXT;

-- Legacy vectors have no trustworthy model provenance, so discard them and re-embed
-- from the source document on demand rather than comparing incompatible vector spaces.
UPDATE knowledge_chunks
SET embedding = NULL
WHERE embedding IS NOT NULL AND embedding_model IS NULL;

ALTER TABLE knowledge_chunks
    ADD CONSTRAINT knowledge_chunks_embedding_model_consistency
    CHECK ((embedding IS NULL AND embedding_model IS NULL)
        OR (embedding IS NOT NULL AND embedding_model IS NOT NULL));
