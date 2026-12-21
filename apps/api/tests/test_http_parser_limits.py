import pytest
from zyron_api.scans.http_assessment import MAX_HEADER_COUNT, parse_header_lines

def test_exact_header_count_limit_is_accepted():
    parsed = parse_header_lines([f"X-{i}: v" for i in range(MAX_HEADER_COUNT)])
    assert len(parsed) == MAX_HEADER_COUNT

def test_header_without_colon_is_rejected():
    with pytest.raises(ValueError, match="Malformed"):
        parse_header_lines(["not-a-header"])
