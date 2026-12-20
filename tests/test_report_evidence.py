from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_report_includes_owner_scoped_persisted_evidence():
    source = (ROOT / "apps/api/zyron_api/findings/router.py").read_text()
    assert "list_scan_evidence(" in source
    assert '"evidence": evidence' in source
    assert '"persisted_evidence_records": len(evidence)' in source


def test_report_discloses_record_limits_and_scan_status():
    source = (ROOT / "apps/api/zyron_api/findings/router.py").read_text()
    assert '"findings_limit_reached": len(rows) == 500' in source
    assert '"evidence_limit_reached": len(evidence) == 500' in source
    assert '"scan_status": scan["status"]' in source


def test_report_checks_scan_ownership_before_loading_records():
    source = (ROOT / "apps/api/zyron_api/findings/router.py").read_text()
    report = source.split("async def get_scan_report", 1)[1]
    assert report.index("get_scan(scan_id=scan_id, requested_by=principal.user_id)") < report.index(
        "list_scan_findings("
    )
    assert "requested_by=principal.user_id, limit=500" in report
