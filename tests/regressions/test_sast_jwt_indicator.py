# Regression test added in PR #22.
from zyron_api.security_testing.models import SourceFile
from zyron_api.security_testing.sast import analyze_source_files


def test_disabled_jwt_signature_verification_is_reported() -> None:
    findings = analyze_source_files([
        SourceFile(
            path="tokens.py",
            content='jwt.decode(token, options={"verify_signature": False})',
        )
    ])

    assert any(item.rule_id == "ZY-JWT-001" for item in findings)
