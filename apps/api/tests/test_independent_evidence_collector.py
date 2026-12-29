from zyron_api.findings.evidence_collector import (
    EvidenceValidationError,
    IndependentEvidenceCollector,
)


def add(collector, source, outcome="supports", confidence=0.6, verified=False):
    return collector.add(
        category="Injection", target="https://example.test/search",
        title="SQL injection", source_id=source, check_id="sqli-boolean",
        outcome=outcome, confidence=confidence,
        evidence={"signal": "boolean differential"},
        independently_verified=verified,
    )


def test_retries_from_one_source_do_not_count_as_independent():
    collector = IndependentEvidenceCollector()
    first = add(collector, "agent-a")
    second = add(collector, "agent-a", confidence=0.9)
    assert first == second
    result = collector.findings()[0]
    assert result["independent_source_count"] == 1
    assert result["status"] == "potential"
    assert result["confidence"] <= 0.69


def test_independent_verified_support_can_confirm():
    collector = IndependentEvidenceCollector()
    add(collector, "scanner-a", confidence=0.7, verified=True)
    add(collector, "validator-b", confidence=0.7, verified=True)
    result = collector.findings()[0]
    assert result["status"] == "confirmed"
    assert result["independent_source_count"] == 2
    assert result["confidence"] >= 0.8


def test_conflicting_verified_evidence_remains_potential():
    collector = IndependentEvidenceCollector()
    add(collector, "scanner-a", confidence=0.9, verified=True)
    add(collector, "validator-b", outcome="refutes", confidence=0.95, verified=True)
    assert collector.findings()[0]["status"] == "potential"


def test_verified_refutation_without_support_is_false_positive():
    collector = IndependentEvidenceCollector()
    add(collector, "validator-b", outcome="refutes", confidence=0.95, verified=True)
    result = collector.findings()[0]
    assert result["status"] == "false_positive"
    assert result["confidence"] == 0.95


def test_rejects_non_finite_confidence_and_unsupported_outcome():
    collector = IndependentEvidenceCollector()
    try:
        add(collector, "scanner", confidence=float("nan"))
    except EvidenceValidationError:
        pass
    else:
        raise AssertionError("NaN confidence must be rejected")
    try:
        collector.add(
            category="x", target="y", title="z", source_id="a",
            check_id="b", outcome="unknown", confidence=0.5, evidence={},
        )
    except EvidenceValidationError:
        pass
    else:
        raise AssertionError("Unsupported outcomes must be rejected")

def test_same_source_verified_support_and_refutation_remain_conflicted():
    collector = IndependentEvidenceCollector()
    add(collector, "validator", outcome="supports", confidence=0.95, verified=True)
    collector.add(
        category="Injection", target="https://example.test/search",
        title="SQL injection", source_id="validator", check_id="sqli-recheck",
        outcome="refutes", confidence=0.9, evidence={"signal": "no differential"},
        independently_verified=True,
    )
    result = collector.findings()[0]
    assert result["status"] == "potential"
    assert result["supporting_source_count"] == 1
    assert result["refuting_source_count"] == 1
