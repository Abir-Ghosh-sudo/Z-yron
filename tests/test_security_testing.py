import pytest
from pydantic import ValidationError

from zyron_api.security_testing.catalog import TECHNIQUES, catalogue_payload
from zyron_api.security_testing.models import SourceAnalysisRequest, SourceFile
from zyron_api.security_testing.sast import analyze_source_files



@pytest.mark.parametrize(
    ("source", "expected_id"),
    [
        ('cursor.execute(f"SELECT * FROM users WHERE id={user_id}")', 1),
        ("element.innerHTML = user_value", 2),
        ("requests.get(request.url)", 4),
        ("value = eval(user_input)", 5),
        ("open(request.path)", 8),
        ("send_file(request.args['path'])", 6),
        ("etree.XMLParser(resolve_entities=True)", 9),
        ('query = {"$where": user_input}', 10),
        ("subprocess.run(command, shell=True)", 11),
        ("render_template_string(request.args['template'])", 12),
        ("pickle.loads(untrusted_data)", 13),
        ("jwt.decode(token, key, options={'verify_signature': False})", 21),
        ('allow_origins = ["*"]', 23),
        ("redirect(request.args['next'])", 25),
        ("document.write(location.hash)", 31),
        ("print(api_key)", 40),
    ],
)
def test_each_registered_sast_rule_has_a_regression_fixture(
    source: str, expected_id: int
) -> None:
    findings = analyze_source_files([SourceFile(path="fixture.py", content=source)])

    assert any(item.technique_id == expected_id for item in findings)
    matching = [item for item in findings if item.technique_id == expected_id]
    assert all(item.status == "potential" for item in matching)
    assert all(item.evidence.file == "fixture.py" for item in matching)
    assert all(item.evidence.line == 1 for item in matching)



def test_catalogue_has_exactly_40_unique_techniques() -> None:
    assert len(TECHNIQUES) == 40
    assert [item.id for item in TECHNIQUES] == list(range(1, 41))
    assert len({item.name for item in TECHNIQUES}) == 40
    assert len(catalogue_payload()) == 40



def test_catalogue_does_not_claim_full_dynamic_coverage() -> None:
    items = {item["id"]: item for item in catalogue_payload()}
    assert items[1]["status"] == "implemented"
    assert items[14]["status"] == "planned"



def test_source_analysis_request_rejects_traversal_paths() -> None:
    with pytest.raises(ValidationError):
        SourceAnalysisRequest(files=[{"path": "../secrets.env", "content": "x"}])



def test_source_analysis_request_rejects_duplicate_paths() -> None:
    with pytest.raises(ValidationError):
        SourceAnalysisRequest(
            files=[
                {"path": "app.py", "content": "x"},
                {"path": "app.py", "content": "y"},
            ]
        )



def test_source_analysis_request_enforces_total_byte_limit() -> None:
    with pytest.raises(ValidationError):
        SourceAnalysisRequest(
            files=[
                {"path": "large.txt", "content": "a" * 1_000_001},
                {"path": "large2.txt", "content": "b" * 1_000_001},
            ]
        )



def test_source_analysis_request_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        SourceAnalysisRequest(
            files=[{"path": "app.py", "content": "x", "execute": True}]
        )



def test_sast_detects_static_indicators_without_executing_source() -> None:
    request = SourceAnalysisRequest(
        files=[
            {
                "path": "app.py",
                "content": (
                    'cursor.execute(f"SELECT * FROM users WHERE id={user_id}")\n'
                    "subprocess.run(command, shell=True)\n"
                    "value = eval(user_input)\n"
                ),
            },
            {"path": "ui.tsx", "content": "element.innerHTML = userValue\n"},
        ]
    )
    findings = analyze_source_files(request.files)
    ids = {item.technique_id for item in findings}

    assert {1, 2, 5, 11}.issubset(ids)
    assert all(item.status == "potential" for item in findings)
    assert all(item.evidence.line >= 1 for item in findings)



def test_invalid_python_is_not_executed_or_crashed() -> None:
    request = SourceAnalysisRequest(
        files=[{"path": "broken.py", "content": "def broken(:\n"}]
    )

    assert analyze_source_files(request.files) == []



def test_sast_deduplicates_same_rule_on_same_line() -> None:
    source = SourceFile(path="app.py", content="eval(user_input); eval(other_input)")

    findings = analyze_source_files([source])
    matching = [
        item
        for item in findings
        if item.rule_id == "ZY-RCE-001" and item.evidence.line == 1
    ]

    assert len(matching) == 1



def test_sast_preserves_distinct_evidence_lines() -> None:
    source = SourceFile(
        path="app.py",
        content="eval(first_input)\neval(second_input)",
    )

    findings = analyze_source_files([source])
    matching = [item for item in findings if item.rule_id == "ZY-RCE-001"]

    assert [item.evidence.line for item in matching] == [1, 2]



def test_sast_detects_request_controlled_file_inclusion() -> None:
    request = SourceAnalysisRequest(
        files=[
            {
                "path": "views.py",
                "content": "send_file(request.args['path'])",
            }
        ]
    )
    findings = analyze_source_files(request.files)

    assert any(
        item.technique_id == 6 and item.rule_id == "ZY-LFI-001"
        for item in findings
    )
