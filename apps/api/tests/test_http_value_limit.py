import pytest
from zyron_api.scans.http_assessment import MAX_HEADER_VALUE, normalize_header_value

def test_header_value_at_limit_is_accepted():
    assert len(normalize_header_value("x" * MAX_HEADER_VALUE)) == MAX_HEADER_VALUE

def test_header_value_over_limit_is_rejected():
    with pytest.raises(ValueError, match="configured limit"):
        normalize_header_value("x" * (MAX_HEADER_VALUE + 1))
