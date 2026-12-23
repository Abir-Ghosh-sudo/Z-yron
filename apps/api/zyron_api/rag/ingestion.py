"""Safe, bounded text extraction for uploaded knowledge documents.

Archives and markup are parsed as data only. No macros, scripts, links, or embedded
objects are executed. PDF extraction uses optional pypdf; DOCX and HTML use stdlib.
"""
from __future__ import annotations

import io
import re
import zipfile
from html.parser import HTMLParser
from pathlib import PurePosixPath
from xml.etree import ElementTree

from zyron_api.rag.engine import RAGInputError, normalize_text

MAX_UPLOAD_BYTES = 15 * 1024 * 1024
MAX_EXTRACTED_CHARS = 2_000_000
MAX_DOCX_UNCOMPRESSED = 40 * 1024 * 1024
MAX_PDF_PAGES = 500


class _TextHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._ignored = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() in {"script", "style", "noscript", "svg"}:
            self._ignored += 1
        elif tag.lower() in {"p", "div", "br", "li", "h1", "h2", "h3", "tr"}:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in {"script", "style", "noscript", "svg"} and self._ignored:
            self._ignored -= 1
        elif tag.lower() in {"p", "div", "li", "tr"}:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if not self._ignored:
            self.parts.append(data)


def _bounded_text(value: str) -> str:
    text = normalize_text(value)
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    if not text:
        raise RAGInputError("The uploaded file contains no extractable text")
    if len(text) > MAX_EXTRACTED_CHARS:
        raise RAGInputError("Extracted document exceeds the 2 MB text limit")
    return text


def _extract_html(data: bytes) -> str:
    try:
        source = data.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise RAGInputError("HTML files must use UTF-8 encoding") from exc
    parser = _TextHTMLParser()
    parser.feed(source)
    parser.close()
    return _bounded_text(" ".join(parser.parts))


def _extract_docx(data: bytes) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            if sum(item.file_size for item in infos) > MAX_DOCX_UNCOMPRESSED:
                raise RAGInputError("DOCX archive expands beyond the safe size limit")
            if any(
                PurePosixPath(item.filename).is_absolute()
                or ".." in PurePosixPath(item.filename).parts
                for item in infos
            ):
                raise RAGInputError("DOCX archive contains an unsafe path")
            try:
                xml = archive.read("word/document.xml")
            except KeyError as exc:
                raise RAGInputError("DOCX is missing its document body") from exc
    except (zipfile.BadZipFile, OSError) as exc:
        raise RAGInputError("Invalid DOCX archive") from exc
    try:
        root = ElementTree.fromstring(xml)
    except ElementTree.ParseError as exc:
        raise RAGInputError("Invalid DOCX document XML") from exc
    ns = {"w": "http://schemas.openxmlformats.org/wordprocessingml/2006/main"}
    paragraphs = []
    for paragraph in root.findall(".//w:p", ns):
        text = "".join(node.text or "" for node in paragraph.findall(".//w:t", ns))
        if text:
            paragraphs.append(text)
    return _bounded_text("\n".join(paragraphs))


def _extract_pdf(data: bytes) -> str:
    try:
        from pypdf import PdfReader
    except ImportError as exc:
        raise RAGInputError(
            "PDF extraction requires the optional pypdf package in the API/worker environment"
        ) from exc
    try:
        reader = PdfReader(io.BytesIO(data), strict=True)
        if reader.is_encrypted:
            raise RAGInputError("Encrypted PDFs are not supported")
        if len(reader.pages) > MAX_PDF_PAGES:
            raise RAGInputError("PDF exceeds the 500-page limit")
        pages = []
        total = 0
        for page in reader.pages:
            text = page.extract_text() or ""
            total += len(text)
            if total > MAX_EXTRACTED_CHARS:
                raise RAGInputError("Extracted PDF text exceeds the 2 MB limit")
            pages.append(text)
    except RAGInputError:
        raise
    except Exception as exc:
        raise RAGInputError("PDF could not be safely parsed") from exc
    return _bounded_text("\n\n".join(pages))


def extract_document(filename: str, data: bytes) -> tuple[str, str]:
    """Return (source_type, extracted_text) for an allow-listed document format."""
    if not data or len(data) > MAX_UPLOAD_BYTES:
        raise RAGInputError("Upload must be between 1 byte and 15 MB")
    suffix = PurePosixPath(filename.replace("\\", "/")).suffix.lower()
    if suffix in {".txt", ".md", ".markdown"}:
        try:
            text = _bounded_text(data.decode("utf-8-sig"))
        except UnicodeDecodeError as exc:
            raise RAGInputError("Text and Markdown files must use UTF-8 encoding") from exc
        return ("markdown" if suffix != ".txt" else "text", text)
    if suffix in {".html", ".htm"}:
        return "text", _extract_html(data)
    if suffix == ".docx":
        return "text", _extract_docx(data)
    if suffix == ".pdf":
        return "text", _extract_pdf(data)
    raise RAGInputError("Unsupported file type; upload PDF, DOCX, HTML, TXT, or Markdown")
