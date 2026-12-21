import pytest
from zyron_api.scans.http_assessment import normalize_header_name

def test_header_names_are_case_normalized():
    assert normalize_header_name("X-Frame-Options") == "x-frame-options"

@pytest.mark.parametrize("name", ["", "bad name", "x:y", "x\nheader"])
def test_invalid_header_names_are_rejected(name):
    with pytest.raises(ValueError):
        normalize_header_name(name)
