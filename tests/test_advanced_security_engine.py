import pytest

from zyron_api.security_testing.advanced_engine import (
    AdapterResult, ValidationContext, analyze_polyglot_source, verify_evidence,
)
from zyron_api.security_testing.models import SourceFile


def test_polyglot_analysis_finds_js_ts_java_and_go_indicators() -> None:
    files = [
        SourceFile(path="web/app.ts", content="element.innerHTML = userInput\n"),
        SourceFile(path="server/App.java", content="Runtime.getRuntime().exec(command);\n"),
        SourceFile(path="cmd/main.go", content='exec.Command("sh", userInput)\n'),
    ]
    findings = analyze_polyglot_source(files)
    assert {item["technique_id"] for item in findings} >= {2, 11}
    assert all(item["status"] == "potential" for item in findings)


def test_validation_context_fails_closed_without_attestation_or_staging() -> None:
    with pytest.raises(PermissionError):
        ValidationContext("p", "s", False, True, 5).enforce()
    with pytest.raises(PermissionError):
        ValidationContext("p", "s", True, False, 5).enforce()


def test_evidence_verifier_rejects_mismatched_adapter_and_bounds() -> None:
    result = AdapterResult("trusted-adapter", 16, "inconclusive", {"resource": "/profile"}, .5)
    assert verify_evidence(result, expected_adapter="trusted-adapter",
                           expected_technique_id=16)[0]
    assert not verify_evidence(result, expected_adapter="other",
                               expected_technique_id=16)[0]
    invalid = AdapterResult("trusted-adapter", 99, "inconclusive", {"x": 1}, 2.0)
    assert not verify_evidence(invalid, expected_adapter="trusted-adapter",
                               expected_technique_id=99)[0]
