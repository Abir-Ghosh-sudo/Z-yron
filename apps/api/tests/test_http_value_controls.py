import pytest
from zyron_api.scans.http_assessment import normalize_header_value

def test_horizontal_tab_is_allowed_as_optional_whitespace():
    assert normalize_header_value("\tvalue\t") == "value"

def test_embedded_newline_is_rejected():
    with pytest.raises(ValueError, match="control character"):
        normalize_header_value("first\nsecond")
