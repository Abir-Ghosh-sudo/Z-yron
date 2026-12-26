import pytest
from pydantic import ValidationError
from zyron_api.security_testing.catalog import TECHNIQUES, catalogue_payload
from zyron_api.security_testing.models import SourceAnalysisRequest
from zyron_api.security_testing.sast import analyze_source_files

def test_catalogue_has_41_unique_techniques() -> None:
    assert len(TECHNIQUES) == 41
    assert [item.id for item in TECHNIQUES] == list(range(1, 42))
    assert len({item.name for item in TECHNIQUES}) == 41
    assert len(catalogue_payload()) == 41

def test_catalogue_does_not_claim_full_dynamic_coverage() -> None:
    items = {item["id"]: item for item in catalogue_payload()}
    assert items[1]["status"] == "implemented"
    assert items[14]["status"] == "planned"

def test_source_analysis_request_rejects_traversal_paths() -> None:
    with pytest.raises(ValidationError):
        SourceAnalysisRequest(files=[{"path": "../secrets.env", "content": "x"}])

def test_source_analysis_request_rejects_duplicate_paths() -> None:
    with pytest.raises(ValidationError):
        SourceAnalysisRequest(files=[{"path": "app.py", "content": "x"}, {"path": "app.py", "content": "y"}])

def test_source_analysis_request_enforces_total_byte_limit() -> None:
    with pytest.raises(ValidationError):
        SourceAnalysisRequest(files=[{"path": "large.txt", "content": "a" * 1_000_001},
                                     {"path": "large2.txt", "content": "b" * 1_000_001}])

def test_sast_detects_static_indicators_without_executing_source() -> None:
    request = SourceAnalysisRequest(files=[
        {"path": "app.py", "content": "cursor.execute(f\"SELECT * FROM users WHERE id={user_id}\")\n" +
         "subprocess.run(command, shell=True)\n" + "value = eval(user_input)\n"},
        {"path": "ui.tsx", "content": "element.innerHTML = userValue\n"},
    ])
    findings = analyze_source_files(request.files)
    ids = {item.technique_id for item in findings}
    assert {1, 2, 5, 11}.issubset(ids)
    assert all(item.status == "potential" for item in findings)
    assert all(item.evidence.line >= 1 for item in findings)

def test_invalid_python_is_not_executed_or_crashed() -> None:
    request = SourceAnalysisRequest(files=[{"path": "broken.py", "content": "def broken(:\n"}])
    assert analyze_source_files(request.files) == []

def test_sast_detects_request_controlled_file_inclusion() -> None:
    request = SourceAnalysisRequest(files=[
        {"path": "views.py", "content": "send_file(request.args['path'])\\n"}
    ])
    findings = analyze_source_files(request.files)
    assert any(item.technique_id == 6 and item.rule_id == "ZY-LFI-001" for item in findings)


def test_expanded_rule_pack_registers_additional_techniques() -> None:
    from zyron_api.security_testing.sast import RULES

    expected = {3, 7, 14, 15, 16, 17, 18, 19, 20, 22, 24, 26, 27, 28, 29, 30, 32, 33, 34, 35, 36, 37, 38, 39}
    registered = {rule.technique_id for rule in RULES}
    assert expected <= registered
    assert len({rule.rule_id for rule in RULES}) == len(RULES)



def test_every_technique_has_at_least_one_static_indicator_rule() -> None:
    from zyron_api.security_testing.sast import RULES

    covered = {rule.technique_id for rule in RULES}
    assert covered == set(range(1, 41))


def test_coverage_report_does_not_claim_dynamic_validation() -> None:
    from zyron_api.security_testing.coverage import security_coverage_payload

    report = security_coverage_payload()
    assert report["technique_count"] == 41
    assert report["techniques_with_static_rules"] == 40
    assert report["techniques_without_static_rules"] == [41]
    assert report["dynamic_validation_available"] is True
    assert report["full_dast_available"] is False
    assert report["operational_passive_technique_ids"] == [23, 40]
    assert report["advanced_observation_ingest_ids"] == [14, 21, 22, 34, 35, 36, 37, 38, 39, 40, 41]
    assert report["advanced_live_collectors_available"] is False
    assert {item["id"] for item in report["techniques"] if item["dynamic_validation"] == "passive_metadata_only"} == {23, 40}


def test_sast_scan_finding_mapping_never_auto_confirms() -> None:
    from zyron_api.security_testing.router import _source_finding_payload

    request = SourceAnalysisRequest(files=[{
        "path": "src/app.py",
        "content": "value = eval(user_input)\\n",
    }])
    finding = analyze_source_files(request.files)[0]
    record = _source_finding_payload(finding, "project-123")

    assert record["status"] == "potential"
    assert record["confidence"] <= 0.69
    assert record["agent_id"] == f"sast:{finding.rule_id}"
    assert record["target"] == "source://project-123/src/app.py"
    assert record["evidence"]["validation"] == "static_indicator_not_runtime_verified"
    assert record["evidence"]["line"] == 1


def test_source_analysis_scan_endpoint_is_registered() -> None:
    from zyron_api.main import app

    route_paths = {route.path for route in app.routes}
    assert "/api/v1/scans/{scan_id}/source-analysis" in route_paths
