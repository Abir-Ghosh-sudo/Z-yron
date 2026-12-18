# Regression test added in PR #21.
from zyron_api.security_testing.models import SourceFile
from zyron_api.security_testing.sast import analyze_source_files


def test_pickle_loads_is_reported_as_potential() -> None:
    findings = analyze_source_files([
        SourceFile(path="deserialize.py", content="value = pickle.loads(payload)")
    ])

    assert any(item.rule_id == "ZY-DESER-001" for item in findings)
