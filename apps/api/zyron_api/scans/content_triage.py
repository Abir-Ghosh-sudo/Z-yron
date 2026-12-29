"""Passive response-content triage for bounded, already-collected evidence.

No requests, payloads, template expressions, XML entities, file paths, or commands
are generated or executed here. This module only classifies redacted snippets that
an authorized collector has already captured. Every match is a review signal.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

_MAX_SNIPPET = 16_384
_MAX_FINDINGS = 20

_PATTERNS: dict[str, tuple[tuple[str, re.Pattern[str]], ...]] = {
    "xxe": (
        ("xml_parser_error_disclosure", re.compile(
            r"(?:SAXParseException|XMLSyntaxError|DOCTYPE is disallowed|external entity)",
            re.IGNORECASE,
        )),
        ("xml_entity_processing_error", re.compile(
            r"(?:EntityRef: expecting|undefined entity|entity .* not defined)",
            re.IGNORECASE,
        )),
    ),
    "ssti": (
        ("template_engine_error_disclosure", re.compile(
            r"(?:TemplateSyntaxError|TemplateNotFound|Jinja2? .*Error|Twig\\Error|"
            r"freemarker\\.core\\.TemplateException|VelocityException)",
            re.IGNORECASE,
        )),
    ),
    "lfi": (
        ("local_path_error_disclosure", re.compile(
            r"(?:No such file or directory|failed to open stream|"
            r"include\\(\\).*failed|java\\.io\\.FileNotFoundException)",
            re.IGNORECASE,
        )),
        ("sensitive_file_shape_disclosure", re.compile(
            r"(?m)^(?:root|daemon|www-data):[^\\n]{1,200}:/",
            re.IGNORECASE,
        )),
    ),
    "rce": (
        ("runtime_or_command_error_disclosure", re.compile(
            r"(?:java\\.lang\\.RuntimeException|ProcessBuilder|"
            r"child_process\\.(?:exec|spawn)|subprocess\\.(?:Popen|run)|"
            r"system\\(\\): .*failed)",
            re.IGNORECASE,
        )),
    ),
}


@dataclass(frozen=True, slots=True)
class ContentTriageFinding:
    category: Literal["xxe", "ssti", "lfi", "rce"]
    signal: str
    confidence: float
    status: Literal["potential"]
    snippet_fingerprint: str


def triage_response_excerpt(
    excerpt: str,
    *,
    categories: tuple[str, ...] = ("xxe", "ssti", "lfi", "rce"),
) -> list[ContentTriageFinding]:
    """Identify framework/parser error disclosures without retaining response text."""
    import hashlib

    if not isinstance(excerpt, str) or len(excerpt) > _MAX_SNIPPET:
        raise ValueError("Response excerpt must be text no larger than 16 KiB")
    if len(categories) > 4 or any(category not in _PATTERNS for category in categories):
        raise ValueError("Unsupported content-triage category")
    digest = hashlib.sha256(excerpt.encode("utf-8", errors="replace")).hexdigest()
    findings: list[ContentTriageFinding] = []
    for category in categories:
        for signal, pattern in _PATTERNS[category]:
            if pattern.search(excerpt):
                findings.append(ContentTriageFinding(
                    category=category, signal=signal, confidence=0.35,
                    status="potential", snippet_fingerprint=digest,
                ))
                if len(findings) >= _MAX_FINDINGS:
                    return findings
    return findings
