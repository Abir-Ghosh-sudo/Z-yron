from __future__ import annotations

import asyncio
import io
import os
import zipfile
from uuid import uuid4

import pytest

from zyron_api.rag.engine import RAGInputError
from zyron_api.rag.ingestion import extract_document


def test_html_parser_strips_active_content_and_keeps_text() -> None:
    source = b"<html><h1>SQL injection</h1><script>alert(1)</script><p>Use parameters.</p></html>"
    source_type, text = extract_document("guide.html", source)
    assert source_type == "text"
    assert "SQL injection" in text
    assert "Use parameters." in text
    assert "alert" not in text


def test_docx_parser_extracts_paragraph_text() -> None:
    document_xml = b"""<?xml version="1.0" encoding="UTF-8"?>
    <w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
      <w:body><w:p><w:r><w:t>Secure API design</w:t></w:r></w:p></w:body>
    </w:document>"""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("word/document.xml", document_xml)
    source_type, text = extract_document("security.docx", buffer.getvalue())
    assert source_type == "text"
    assert text == "Secure API design"


def test_docx_parser_rejects_invalid_archive() -> None:
    with pytest.raises(RAGInputError, match="Invalid DOCX"):
        extract_document("bad.docx", b"not a zip file")


def test_upload_parser_rejects_unsupported_and_oversized_files() -> None:
    with pytest.raises(RAGInputError, match="Unsupported"):
        extract_document("payload.exe", b"hello")
    with pytest.raises(RAGInputError, match="15 MB"):
        extract_document("large.txt", b"x" * (15 * 1024 * 1024 + 1))


def test_pdf_without_optional_parser_fails_explicitly(monkeypatch) -> None:
    import builtins

    original_import = builtins.__import__

    def guarded_import(name, *args, **kwargs):
        if name == "pypdf":
            raise ImportError("not installed")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", guarded_import)
    with pytest.raises(RAGInputError, match="requires the optional pypdf"):
        extract_document("report.pdf", b"%PDF-1.4")


def test_rag_upload_and_job_routes_are_registered() -> None:
    from zyron_api.main import app

    paths = set(app.openapi()["paths"])
    assert "/api/v1/knowledge/documents/upload" in paths
    assert "/api/v1/knowledge/jobs/{job_id}" in paths


def test_background_worker_indexes_html_upload(monkeypatch) -> None:
    from zyron_api.rag import worker

    job_id = uuid4()
    document_id = uuid4()
    html = b"<h1>Authentication</h1><p>Use short-lived sessions.</p>"

    async def claim(*, worker_id):
        return {
            "job_id": job_id,
            "owner_id": "owner-1",
            "project_id": None,
            "filename": "auth.html",
            "file_bytes": html,
            "attempts": 1,
            "max_attempts": 3,
        }

    async def create(**kwargs):
        assert kwargs["owner_id"] == "owner-1"
        assert kwargs["source_type"] == "text"
        assert "Authentication" in " ".join(kwargs["chunks"])
        return {"document_id": document_id}

    async def complete(**kwargs):
        assert kwargs["job_id"] == job_id
        assert kwargs["document_id"] == document_id
        return True

    async def no_embeddings(texts):
        return None

    monkeypatch.setattr(worker, "claim_ingestion_job", claim)
    monkeypatch.setattr(worker, "create_document", create)
    monkeypatch.setattr(worker, "complete_ingestion_job", complete)
    monkeypatch.setattr(worker, "embed_texts", no_embeddings)

    assert asyncio.run(worker.process_ingestion_job(worker_id="test-worker")) is True


def test_background_worker_marks_invalid_file_failed(monkeypatch) -> None:
    from zyron_api.rag import worker

    captured = {}

    async def claim(*, worker_id):
        return {
            "job_id": uuid4(), "owner_id": "owner-1", "project_id": None,
            "filename": "bad.exe", "file_bytes": b"bad",
            "attempts": 1, "max_attempts": 3,
        }

    async def fail(**kwargs):
        captured.update(kwargs)
        return True

    monkeypatch.setattr(worker, "claim_ingestion_job", claim)
    monkeypatch.setattr(worker, "fail_ingestion_job", fail)
    assert asyncio.run(worker.process_ingestion_job(worker_id="test-worker")) is True
    assert captured["error_code"].startswith("Unsupported")
    assert captured["max_attempts"] == 1



@pytest.mark.skipif(not os.getenv("DATABASE_URL"), reason="PostgreSQL integration test")
def test_postgres_ingestion_job_claim_and_status_roundtrip() -> None:
    from zyron_api.persistence.rag_jobs import (
        claim_ingestion_job, enqueue_ingestion, fail_ingestion_job, get_ingestion_job,
    )

    async def scenario():
        owner_id = f"rag-test-{uuid4()}"
        queued = await enqueue_ingestion(
            owner_id=owner_id,
            project_id=None,
            filename="notes.txt",
            source_type="text",
            file_bytes=b"queued security knowledge",
        )
        job_id = queued["job_id"]
        claimed = await claim_ingestion_job(worker_id="rag-test-worker")
        assert claimed is not None
        assert claimed["job_id"] == job_id
        assert claimed["file_bytes"] == b"queued security knowledge"
        assert claimed["status"] == "processing"
        visible = await get_ingestion_job(owner_id=owner_id, job_id=job_id)
        assert visible is not None and visible["status"] == "processing"
        assert await fail_ingestion_job(
            job_id=job_id, worker_id="rag-test-worker",
            attempts=1, max_attempts=1, error_code="TEST_FAILURE",
        )
        failed = await get_ingestion_job(owner_id=owner_id, job_id=job_id)
        assert failed is not None and failed["status"] == "failed"

    asyncio.run(scenario())


def test_background_worker_stops_when_lease_is_lost_before_parsing(monkeypatch) -> None:
    from zyron_api.rag import worker

    async def claim(*, worker_id):
        return {
            "job_id": uuid4(), "owner_id": "owner-1", "project_id": None,
            "filename": "notes.txt", "file_bytes": b"private knowledge",
            "attempts": 1, "max_attempts": 3,
        }

    async def renew(*, job_id, worker_id):
        return False

    async def fail(**kwargs):
        raise AssertionError("a worker without a lease must not mutate the job")

    async def create(**kwargs):
        raise AssertionError("a worker without a lease must not create a document")

    async def immediate_yield(_seconds):
        loop = asyncio.get_running_loop()
        future = loop.create_future()
        loop.call_soon(future.set_result, None)
        await future

    monkeypatch.setattr(worker, "claim_ingestion_job", claim)
    monkeypatch.setattr(worker, "renew_ingestion_job_lease", renew)
    monkeypatch.setattr(worker, "fail_ingestion_job", fail)
    monkeypatch.setattr(worker, "create_document", create)
    monkeypatch.setattr(worker.asyncio, "sleep", immediate_yield)

    assert asyncio.run(worker.process_ingestion_job(worker_id="stale-worker")) is True


def test_reembedding_rejects_non_finite_and_inconsistent_vectors_before_db_access() -> None:
    from zyron_api.persistence.rag import replace_document_embeddings

    async def scenario() -> None:
        with pytest.raises(ValueError, match="finite"):
            await replace_document_embeddings(
                owner_id="owner-1", document_id=uuid4(),
                embeddings=[[float("nan")] * 8], embedding_model="local-test",
            )
        with pytest.raises(ValueError, match="same dimensions"):
            await replace_document_embeddings(
                owner_id="owner-1", document_id=uuid4(),
                embeddings=[[0.1] * 8, [0.2] * 9], embedding_model="local-test",
            )

    asyncio.run(scenario())


def test_dedicated_rag_worker_entrypoint_closes_database_pool(monkeypatch) -> None:
    from zyron_api import rag_worker_main

    events: list[str] = []

    def validate() -> None:
        events.append("validate")

    async def open_database() -> None:
        events.append("open")

    async def close_database() -> None:
        events.append("close")

    async def stop_worker(*, worker_id: str) -> None:
        events.append(f"worker:{worker_id}")
        raise RuntimeError("test stop")

    monkeypatch.setattr(rag_worker_main, "validate_runtime_configuration", validate)
    monkeypatch.setattr(rag_worker_main, "open_pool", open_database)
    monkeypatch.setattr(rag_worker_main, "close_pool", close_database)
    monkeypatch.setattr(rag_worker_main, "run_rag_ingestion_worker", stop_worker)
    monkeypatch.setattr(rag_worker_main.socket, "gethostname", lambda: "test-host")

    with pytest.raises(RuntimeError, match="test stop"):
        asyncio.run(rag_worker_main.main())

    assert events == ["validate", "open", "worker:test-host-rag", "close"]
