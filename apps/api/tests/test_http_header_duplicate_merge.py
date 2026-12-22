from zyron_api.scans.http_assessment import parse_header_lines

def test_ordinary_duplicate_headers_are_combined():
    assert parse_header_lines(["X-Trace: a", "X-Trace: b"])["x-trace"] == "a, b"
