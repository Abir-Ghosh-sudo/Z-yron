"""Bounded parser for the official MITRE CWE XML catalog archive."""
from __future__ import annotations
import io
import zipfile
from typing import Any
from xml.etree import ElementTree

MAX_ARCHIVE_BYTES = 25 * 1024 * 1024
MAX_XML_BYTES = 100 * 1024 * 1024
MAX_WEAKNESSES = 50000

def parse_cwe_catalog(data: bytes) -> list[dict[str, Any]]:
    """Parse MITRE CWE weakness entries without resolving external XML entities."""
    if not data or len(data) > MAX_ARCHIVE_BYTES:
        raise ValueError("CWE catalog archive exceeds the 25 MB limit")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            candidates = [item for item in archive.infolist() if item.filename.lower().endswith(".xml") and not item.is_dir()]
            if len(candidates) != 1:
                raise ValueError("CWE archive must contain exactly one XML catalog")
            info = candidates[0]
            if info.file_size > MAX_XML_BYTES or info.file_size < 1 or info.filename.startswith(("/", "\\")) or ".." in info.filename.replace("\\", "/").split("/"):
                raise ValueError("CWE XML catalog has an unsafe path or size")
            xml = archive.read(info)
    except (zipfile.BadZipFile, OSError) as exc:
        raise ValueError("Invalid CWE catalog archive") from exc
    if b"<!DOCTYPE" in xml.upper() or b"<!ENTITY" in xml.upper():
        raise ValueError("DTD and entity declarations are not allowed in CWE XML")
    try:
        root = ElementTree.fromstring(xml)
    except ElementTree.ParseError as exc:
        raise ValueError("Invalid CWE XML catalog") from exc
    output = []
    seen_ids: set[str] = set()
    for element in root.iter():
        if element.tag.split("}")[-1] != "Weakness":
            continue
        identifier, name = element.attrib.get("ID", ""), element.attrib.get("Name", "")
        if not identifier.isdigit() or not name or len(name) > 300:
            continue
        cwe_id = f"CWE-{identifier}"
        if cwe_id in seen_ids:
            raise ValueError(f"Duplicate weakness identifier in CWE catalog: {cwe_id}")
        seen_ids.add(cwe_id)
        def child_text(tag: str, limit: int) -> str:
            found = next((node for node in element if node.tag.split("}")[-1] == tag), None)
            return " ".join("".join(found.itertext()).split())[:limit] if found is not None else ""
        mitigations = []
        for node in element.iter():
            if node.tag.split("}")[-1] == "Mitigation":
                value = " ".join("".join(node.itertext()).split())
                if value:
                    mitigations.append(value[:2000])
        output.append({"cwe_id": cwe_id, "name": name, "description": child_text("Description", 12000), "extended_description": child_text("Extended_Description", 20000), "likelihood": child_text("Likelihood_Of_Exploit", 120), "mitigations": mitigations[:30], "source_url": f"https://cwe.mitre.org/data/definitions/{identifier}.html"})
        if len(output) > MAX_WEAKNESSES:
            raise ValueError("CWE catalog exceeds the 50000 weakness limit")
    if not output:
        raise ValueError("CWE XML did not contain any valid weakness entries")
    return output
