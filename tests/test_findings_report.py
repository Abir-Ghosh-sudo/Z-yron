from zyron_api.persistence.findings import summarize_findings


def test_report_summary_counts_severity_and_triage_status() -> None:
    rows = [
        {"severity": "critical", "status": "confirmed"},
        {"severity": "high", "status": "potential"},
        {"severity": "high", "status": "false_positive"},
    ]
    assert summarize_findings(rows) == {
        "total": 3,
        "by_severity": {"critical": 1, "high": 2, "medium": 0, "low": 0, "info": 0},
        "by_status": {"potential": 1, "confirmed": 1, "false_positive": 1, "accepted_risk": 0},
    }


def test_empty_report_has_zero_counts() -> None:
    summary = summarize_findings([])
    assert summary["total"] == 0
    assert all(value == 0 for value in summary["by_severity"].values())
    assert all(value == 0 for value in summary["by_status"].values())
