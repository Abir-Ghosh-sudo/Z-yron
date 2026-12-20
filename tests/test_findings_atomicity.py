from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_finding_status_and_audit_share_one_transaction():
    source = (ROOT / "apps/api/zyron_api/persistence/findings.py").read_text()
    function = source.split("async def update_finding_status", 1)[1]
    assert "async with connection() as conn:" in function
    assert "UPDATE findings AS f SET status" in function
    assert "INSERT INTO audit_events" in function
    assert function.index("UPDATE findings AS f SET status") < function.index(
        "INSERT INTO audit_events"
    )


def test_finding_list_limit_is_bounded():
    source = (ROOT / "apps/api/zyron_api/persistence/findings.py").read_text()
    assert "if not 1 <= limit <= 500" in source
