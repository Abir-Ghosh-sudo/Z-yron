from __future__ import annotations

import io
import zipfile

import pytest

from zyron_api.vuln_intel.cwe_catalog import parse_cwe_catalog


def _archive(xml: bytes) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("cwec_test.xml", xml)
    return buffer.getvalue()


def test_cwe_catalog_parser_extracts_weakness_and_mitigations():
    xml = b"""<Weakness_Catalog><Weaknesses><Weakness ID="89" Name="SQL Injection"><Description>Improperly neutralized input.</Description><Extended_Description>Untrusted values change query syntax.</Extended_Description><Potential_Mitigations><Mitigation><Description>Use parameterized queries.</Description></Mitigation></Potential_Mitigations></Weakness></Weaknesses></Weakness_Catalog>"""
    entries = parse_cwe_catalog(_archive(xml))
    assert len(entries) == 1
    assert entries[0]["cwe_id"] == "CWE-89"
    assert entries[0]["name"] == "SQL Injection"
    assert entries[0]["mitigations"] == ["Use parameterized queries."]
    assert entries[0]["source_url"].endswith("/89.html")


def test_cwe_catalog_parser_rejects_entity_declarations():
    xml = b"""<!DOCTYPE foo [<!ENTITY x "expansion">]><Weakness_Catalog><Weaknesses><Weakness ID="89" Name="SQL Injection"><Description>&x;</Description></Weakness></Weaknesses></Weakness_Catalog>"""
    with pytest.raises(ValueError, match="DTD"):
        parse_cwe_catalog(_archive(xml))


def test_cwe_catalog_parser_rejects_bad_archive():
    with pytest.raises(ValueError, match="Invalid CWE"):
        parse_cwe_catalog(b"not a zip")


def test_cwe_catalog_parser_rejects_multiple_xml_files():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("one.xml", b"<root/>")
        archive.writestr("two.xml", b"<root/>")
    with pytest.raises(ValueError, match="exactly one"):
        parse_cwe_catalog(buffer.getvalue())


def test_cwe_catalog_parser_rejects_duplicate_weakness_identifiers():
    xml = b"""<Weakness_Catalog><Weaknesses>
    <Weakness ID="89" Name="SQL Injection"><Description>First.</Description></Weakness>
    <Weakness ID="89" Name="Duplicate SQL Injection"><Description>Second.</Description></Weakness>
    </Weaknesses></Weakness_Catalog>"""
    with pytest.raises(ValueError, match="Duplicate weakness identifier"):
        parse_cwe_catalog(_archive(xml))
