"""Background execution for durable security knowledge ingestion jobs."""
from __future__ import annotations

import asyncio
import logging
import re
from pathlib import PurePosixPath

from zyron_api.persistence.rag import create_document
from zyron_api.persistence.rag_jobs import (
    claim_ingestion_job, complete_ingestion_job, fail_ingestion_job,
    renew_ingestion_job_lease,
)
from zyron_api.rag.engine import (
    RAGInputError, chunk_text, content_hash, embed_texts, embedding_model_name,
)
from zyron_api.rag.ingestion import extract_document

logger = logging.getLogger(__name__)


async def process_ingestion_job(*, worker_id: str) -> bool:
    job = await claim_ingestion_job(worker_id=worker_id)
    if job is None:
        return False

    job_id = job["job_id"]
    attempts = int(job["attempts"])
    max_attempts = int(job["max_attempts"])
    lease_lost = asyncio.Event()

    async def maintain_lease() -> None:
        while True:
            await asyncio.sleep(30)
            try:
                renewed = await renew_ingestion_job_lease(
                    job_id=job_id, worker_id=worker_id,
                )
            except Exception:
                # A worker that cannot prove lease ownership must stop. Continuing
                # after a database/network error risks duplicate concurrent ingestion.
                logger.exception("Could not renew RAG ingestion lease: %s", job_id)
                lease_lost.set()
                return
            if not renewed:
                lease_lost.set()
                return

    heartbeat_task = asyncio.create_task(maintain_lease())
    try:
        # Give the heartbeat a chance to detect a reclaimed lease before parsing.
        await asyncio.sleep(0)
        if lease_lost.is_set():
            logger.warning("RAG ingestion lease unavailable at worker start: %s", job_id)
            return True
        raw = job.get("file_bytes")
        if isinstance(raw, memoryview):
            raw = raw.tobytes()
        if not isinstance(raw, bytes) or not raw:
            raise RAGInputError("INGESTION_PAYLOAD_MISSING")
        source_type, extracted = extract_document(job["filename"], raw)
        if lease_lost.is_set():
            logger.warning("RAG ingestion lease lost during extraction: %s", job_id)
            return True
        chunks = chunk_text(extracted)
        vectors = await embed_texts(chunks)
        if lease_lost.is_set():
            logger.warning("RAG ingestion lease lost during embedding: %s", job_id)
            return True
        title = PurePosixPath(job["filename"]).stem.strip()[:160] or "Uploaded document"
        title = re.sub(r"[\x00-\x1f]", " ", title)
        document = await create_document(
            owner_id=job["owner_id"],
            project_id=job["project_id"],
            title=title,
            source_type=source_type,
            content_hash=content_hash(extracted),
            metadata={
                "original_filename": job["filename"],
                "ingestion_job_id": str(job_id),
                "ingestion_method": "background_file_parser",
            },
            chunks=chunks,
            embeddings=vectors,
            embedding_model=embedding_model_name() if vectors is not None else None,
        )
        if lease_lost.is_set():
            logger.warning("RAG ingestion lease lost before completion: %s", job_id)
            return True
        if not await complete_ingestion_job(
            job_id=job_id, worker_id=worker_id, document_id=document["document_id"],
        ):
            logger.warning("RAG ingestion lease lost before completion: %s", job_id)
        return True
    except asyncio.CancelledError:
        raise
    except RAGInputError as exc:
        await fail_ingestion_job(
            job_id=job_id, worker_id=worker_id, attempts=attempts,
            max_attempts=attempts, error_code=str(exc)[:80] or "INVALID_DOCUMENT",
        )
        logger.info("Rejected RAG ingestion job %s: %s", job_id, exc)
        return True
    except Exception:
        logger.exception("RAG ingestion job failed: %s", job_id)
        await fail_ingestion_job(
            job_id=job_id, worker_id=worker_id, attempts=attempts,
            max_attempts=max_attempts, error_code="INGESTION_WORKER_ERROR",
        )
        return True
    finally:
        heartbeat_task.cancel()
        await asyncio.gather(heartbeat_task, return_exceptions=True)


async def run_rag_ingestion_worker(
    *, worker_id: str, poll_interval_seconds: float = 1.0,
) -> None:
    if not 0.1 <= poll_interval_seconds <= 30:
        raise ValueError("poll_interval_seconds must be between 0.1 and 30")
    while True:
        try:
            worked = await process_ingestion_job(worker_id=worker_id)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("RAG ingestion queue poll failed")
            await asyncio.sleep(min(5.0, poll_interval_seconds * 5))
            continue
        if not worked:
            await asyncio.sleep(poll_interval_seconds)
