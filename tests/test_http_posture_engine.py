from zyron_api.scans import http_assessment


def test_clickjacking_detected_when_no_frame_policy_exists():
    assert http_assessment.frame_protection_issues({}) == [
        "clickjacking-frame-protection-absent"
    ]


def test_clickjacking_detected_for_permissive_frame_policy():
    assert http_assessment.frame_protection_issues({
        "x-frame-options": "ALLOWALL",
    }) == ["clickjacking-x-frame-options-allowall"]
    assert http_assessment.frame_protection_issues({
        "content-security-policy": "default-src 'self'; frame-ancestors *",
    }) == ["clickjacking-frame-ancestors-wildcard"]


def test_valid_frame_policy_suppresses_clickjacking_indicator():
    assert http_assessment.frame_protection_issues({
        "x-frame-options": "DENY",
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
    }) == []


def test_passive_http_issue_mapping_is_conservative():
    assert http_assessment.issue_technique_id("cookie-missing-httponly") == 19
    assert http_assessment.issue_technique_id("clickjacking-frame-protection-absent") == 24
    assert http_assessment.issue_technique_id("personalized-response-publicly-cacheable") == 40
    assert http_assessment.issue_technique_id("cors-wildcard-origin") == 23
    assert http_assessment.issue_technique_id("server") == 40
    assert http_assessment.issue_technique_id("hsts-absent") is None


def test_passive_assessment_includes_clickjacking_and_cookie_posture():
    issues = http_assessment.assessment_issues({
        "set-cookie": "session=redacted; Path=/",
    }, "https", 200)
    assert "clickjacking-frame-protection-absent" in issues
    assert "cookie-missing-secure" in issues
    assert "cookie-missing-httponly" in issues
    assert "cookie-missing-samesite" in issues
