from zyron_api.scans.http_assessment import parse_header_lines

def test_colons_inside_field_values_are_preserved():
    assert parse_header_lines(["Location: https://example.test/a:b"])["location"] == "https://example.test/a:b"
