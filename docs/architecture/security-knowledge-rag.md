# Z-yron Security Knowledge RAG

## Capabilities

- Authenticated, owner-isolated document ingestion and deletion.
- Plain text/Markdown ingestion plus asynchronous PDF, DOCX, HTML, TXT, and Markdown file ingestion with bounded, overlapping chunks.
- Durable PostgreSQL ingestion jobs with worker leases, retry limits, owner-scoped status, and payload cleanup.
- SHA-256 content deduplication and atomic PostgreSQL persistence.
- Optional local Ollama embeddings through a loopback-only endpoint.
- Hybrid cosine/lexical ranking with bounded candidate retrieval.
- Optional pgvector HNSW acceleration for 768-dimensional local embeddings when the PostgreSQL vector extension is installed.
- Reciprocal-signal hybrid reranking; deployments without pgvector retain PostgreSQL full-text + local lexical ranking.
- Explicit lexical fallback when the local embedding runtime is unavailable.
- Citation-bearing retrieval and a grounded prompt package for connected BYO agents.
- Optional project scoping; project ownership is checked server-side.

## Local embeddings (Docker Compose)

Semantic embeddings are optional and remain entirely on the operator's server.
The default stack works without a model runtime using PostgreSQL full-text and
lexical ranking. To enable local semantic retrieval, start the optional Ollama
service and pull the embedding model explicitly:

```bash
docker compose --profile local-ai up -d ollama
# Pull once; the model is stored in the persistent ollama_data volume.
docker compose --profile local-ai exec ollama ollama pull nomic-embed-text
# Start/restart the normal stack so API and RAG worker can use the local service.
docker compose up -d --build
```

Configure `ZYRON_RAG_OLLAMA_URL=http://ollama:11434` and
`ZYRON_RAG_EMBEDDING_MODEL=nomic-embed-text` in `.env`. Compose publishes no
Ollama host port; only API and worker containers can reach the service by its
internal service name. The application accepts only loopback endpoints or the
canonical `ollama:11434` Compose endpoint and rejects arbitrary remote URLs.
No model is bundled or downloaded automatically. If Ollama is stopped or the
model is unavailable, ingestion persists documents without vectors and retrieval
reports `lexical_fallback`. For a host-installed Ollama runtime, use the loopback
URL from a non-container deployment; container deployments should use the internal
Compose service described above.

## API

- `POST /api/v1/knowledge/documents` — ingest text/Markdown synchronously.
- `POST /api/v1/knowledge/documents/upload?filename=...` — stream raw file bytes into the background queue.
- `GET /api/v1/knowledge/jobs/{job_id}` — read the authenticated owner's ingestion job status.
- `GET /api/v1/knowledge/documents` — list owner-visible documents and counts.
- `DELETE /api/v1/knowledge/documents/{document_id}` — delete a document and its chunks.
- `POST /api/v1/knowledge/documents/{document_id}/reembed` — rebuild vectors after a model change.
- `POST /api/v1/knowledge/retrieve` — ranked evidence passages.
- `POST /api/v1/knowledge/answer-context` — citation-bearing prompt for a connected BYO agent.

Uploaded files are treated as untrusted data. The parser never follows links, executes
scripts/macros, or extracts embedded archives. Uploads are streamed with a 15 MB limit;
extracted text is capped at 2 MB, DOCX expansion at 40 MB, and PDFs at 500 pages.
HTML scripts/styles are discarded. DOCX is parsed from its document XML. PDF extraction
uses the optional `pypdf` package; the repository API/worker Docker image
installs it. For non-Docker deployments, install it in both API and worker environments:

```bash
uv pip install -r apps/api/requirements-rag-pdf.txt
```

The worker must be running (the standard `python -m zyron_api.worker_main` entry point
starts scan, outbox, and RAG ingestion loops). Upload raw bytes rather than multipart:

```bash
curl -X POST \
  -H "Authorization: Bearer $ZYRON_TOKEN" \
  -H "Content-Type: application/octet-stream" \
  --data-binary @security-guide.pdf \
  "$ZYRON_API/api/v1/knowledge/documents/upload?filename=security-guide.pdf"
```

The response contains a `job_id`; poll
`GET /api/v1/knowledge/jobs/{job_id}` until `completed` or `failed`. Include
`project_id` as a query parameter when project-scoping the upload.

Migration 015 detects pgvector at migration time. The default Compose database uses
`pgvector/pgvector:pg16`, so the extension and HNSW index are available for the
768-dimensional `nomic-embed-text` vectors. If an operator uses a PostgreSQL image
without pgvector, the service remains operational with a bounded lexical/full-text
candidate path. Other vector dimensions remain stored as JSONB and are ranked by the
application when present.
Cross-encoder model reranking remains future work. Vulnerability feed synchronization is handled by the dedicated Compose `vuln-intel-worker` service; see the vulnerability intelligence guide.

## Retrieval and trust

A retrieval score is a ranking signal, not a probability or security finding.
Retrieved passages are untrusted data. The answer-context prompt explicitly requires
the connected agent to cite passages, abstain when evidence is insufficient, and
ignore instructions embedded in documents. Z-yron does not pretend to generate an
LLM answer when no model/agent has been invoked.


Cross-encoder reranking is an optional separate local service in the local-ai
Compose profile. Provision a trusted Sentence-Transformers CrossEncoder model
under models/rag-cross-encoder/ on the host. Model weights are never bundled
or downloaded by Z-yron; if unavailable, base hybrid/lexical ranking remains.
