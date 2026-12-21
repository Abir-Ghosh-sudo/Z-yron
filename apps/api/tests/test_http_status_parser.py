import pytest
from zyron_api.scans.http_assessment import parse_status_line

def test_status_parser_accepts_reason_phrase_with_spaces():
    assert parse_status_line("HTTP/1.1 200 Fine and well") == ("HTTP/1.1", 200)

@pytest.mark.parametrize("line", ["HTTP/1.1 20 OK", "HTTP/1.1 700 Bad", "HTTP/2 200 OK"])
def test_status_parser_rejects_invalid_protocol_or_status(line):
    with pytest.raises(ValueError):
        parse_status_line(line)
