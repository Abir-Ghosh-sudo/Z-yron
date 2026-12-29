from __future__ import annotations

import pytest

from zyron_api.scans.content_triage import triage_response_excerpt


@pytest.mark.parametrize(
    ("category", "excerpt"),
    [
        ("xxe", "XMLSyntaxError: external entity resolution failed"),
        ("ssti", "jinja2 TemplateSyntaxError while rendering template"),
        ("lfi", "Warning: failed to open stream: No such file or directory"),
        ("rce", "java.lang.RuntimeException in ProcessBuilder"),
    ],
)
def test_passive_content_triage_detects_error_disclosure_as_potential(category, excerpt):
    findings = triage_response_excerpt(excerpt, categories=(category,))
    assert findings
    assert findings[0].category == category
    assert findings[0].status == "potential"
    assert findings[0].confidence < 0.5
    assert excerpt not in str(findings[0])


def test_passive_content_triage_does_not_flag_clean_content():
    assert triage_response_excerpt("Welcome to the application") == []


def test_passive_content_triage_does_not_confirm_vulnerability():
    findings = triage_response_excerpt("XMLSyntaxError: external entity")
    assert all(item.status == "potential" for item in findings)


def test_passive_content_triage_rejects_oversized_excerpt():
    with pytest.raises(ValueError, match="16 KiB"):
        triage_response_excerpt("x" * 16_385)


def test_passive_content_triage_rejects_unknown_category():
    with pytest.raises(ValueError, match="Unsupported"):
        triage_response_excerpt("example", categories=("sqli",))
