from zyron_api.scans.http_assessment import response_header_size

def test_header_size_counts_crlf_framing_and_terminator():
    assert response_header_size(["A: b"]) == len(b"A: b\r\n\r\n")
