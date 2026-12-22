from zyron_api.scans.http_assessment import parse_header_lines

def test_empty_header_lines_are_ignored():
    assert parse_header_lines(["", "X-Test: ok", ""]) == {"x-test": "ok"}
