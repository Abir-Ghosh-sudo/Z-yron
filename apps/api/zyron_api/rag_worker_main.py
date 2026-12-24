"""Dedicated production entry point for durable RAG document ingestion."""
from __future__ import annotations

import asyncio
import os
import socket

from zyron_api.config import validate_runtime_configuration
from zyron_api.persistence.db_pool import close_pool, open_pool
from zyron_api.rag.worker import run_rag_ingestion_worker


async def main() -> None:
    """Run the RAG queue consumer with its own bounded database pool."""
    validate_runtime_configuration()
    await open_pool()
    worker_id = os.getenv("ZYRON_RAG_WORKER_ID", f"{socket.gethostname()}-rag")[:128]
    try:
        await run_rag_ingestion_worker(worker_id=worker_id)
    finally:
        await close_pool()


if __name__ == "__main__":
    asyncio.run(main())
