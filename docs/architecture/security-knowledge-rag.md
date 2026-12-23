# Z-yron Security Knowledge RAG

## Capabilities

- Authenticated, owner-isolated document ingestion and deletion.
- Plain text and Markdown ingestion with bounded, overlapping chunks.
- SHA-256 content deduplication and atomic PostgreSQL persistence.
- Optional local Ollama embeddings through a loopback-only endpoint.
- Hybrid cosine/lexical ranking when local embeddings are available.
- Explicit lexical fallback when the local embedding runtime is unavailable.
- Citation-bearing retrieval and a grounded prompt package for connected BYO agents.
- Optional project scoping; project ownership is checked server-side.

## Local embeddings

Install and start Ollama separately, then pull an embedding model such as
`nomic-embed-text`. Configure:

```bash
export ZYRON_RAG_OLLAMA_URL=http://127.0.0.1:11434
export ZYRON_RAG_EMBEDDING_MODEL=nomic-embed-text
```

No external embedding service is contacted. The endpoint rejects non-loopback
embedding URLs. If Ollama is absent or unavailable, ingestion persists documents
without vectors and retrieval reports `lexical_fallback`.

## API

- `POST /api/v1/knowledge/documents` — ingest text/Markdown.
- `GET /api/v1/knowledge/documents` — list owner-visible documents and counts.
- `DELETE /api/v1/knowledge/documents/{document_id}` — delete a document and its chunks.
- `POST /api/v1/knowledge/documents/{document_id}/reembed` — rebuild vectors after a model change.
- `POST /api/v1/knowledge/retrieve` — ranked evidence passages.
- `POST /api/v1/knowledge/answer-context` — citation-bearing prompt for a connected BYO agent.

Document ingestion never fetches arbitrary URLs, executes files, or parses archives.
The current API accepts text content only. Re-embedding is available per document.
File upload parsers, background ingestion, reranking, and automated CVE feed
synchronization are future extensions.

## Retrieval and trust

A retrieval score is a ranking signal, not a probability or security finding.
Retrieved passages are untrusted data. The answer-context prompt explicitly requires
the connected agent to cite passages, abstain when evidence is insufficient, and
ignore instructions embedded in documents. Z-yron does not pretend to generate an
LLM answer when no model/agent has been invoked.
