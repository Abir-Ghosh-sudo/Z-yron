from zyron_api.vuln_intel.curated import curated_catalog_metadata, get_curated_remediation

def test_curated_catalog_is_nonempty_and_references_cwe_entries():
    metadata=curated_catalog_metadata()
    assert metadata["entry_count"] >= 15
    assert "CWE-89" in metadata["cwe_ids"]

def test_curated_remediation_returns_only_requested_known_cwes():
    results=get_curated_remediation(["CWE-89","CWE-918","CWE-999","CWE-89"])
    assert [item["cwe_id"] for item in results] == ["CWE-89","CWE-918"]
    assert all(item["references"][0].startswith("https://cwe.mitre.org/") for item in results)
