# Regression test added in PR #17.
from zyron_api.security_testing.models import SourceFile
from zyron_api.security_testing.sast import analyze_source_files


def test_entity_resolution_enabled_is_reported() -> None:
    findings = analyze_source_files([
        SourceFile(
            path="xml_parser.py",
            content="parser = etree.XMLParser(resolve_entities=True)",
        )
    ])

    assert any(item.rule_id == "ZY-XXE-001" for item in findings)
