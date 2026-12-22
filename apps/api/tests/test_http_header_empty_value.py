from zyron_api.scans.http_assessment import normalize_header_value

def test_empty_header_value_is_valid():
    assert normalize_header_value("  \t") == ""
