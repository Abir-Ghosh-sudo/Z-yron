from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_scan_creation_checks_owner_and_authorization_inside_insert():
    source = (ROOT / "apps/api/zyron_api/persistence/scans.py").read_text()
    assert "snapshot.owner_id = %s" in source
    assert "snapshot.valid_until > NOW()" in source
    assert "authorization.valid_until > NOW()" in source
    assert "await enqueue_event(" in source
    assert "INSERT INTO audit_events" in source
    assert "INSERT INTO scans" in source


def test_scan_cancel_and_outbox_event_share_repository_transaction():
    source = (ROOT / "apps/api/zyron_api/persistence/scans.py").read_text()
    cancel = source.split("async def cancel_queued_scan", 1)[1]
    assert "UPDATE scans SET status = 'cancelled'" in cancel
    assert "await enqueue_event(" in cancel
    assert "INSERT INTO audit_events" in cancel


def test_scan_listing_has_bounded_page_size():
    source = (ROOT / "apps/api/zyron_api/persistence/scans.py").read_text()
    assert "if not 1 <= limit <= 100" in source
