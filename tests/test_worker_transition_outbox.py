from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_scan_completion_state_audit_and_outbox_are_atomic():
    source = (ROOT / "apps/api/zyron_api/persistence/queue.py").read_text()
    finish = source.split("async def finish_scan", 1)[1].split(
        "async def fail_scan", 1
    )[0]
    assert "RETURNING requested_by" in finish
    assert "INSERT INTO audit_events" in finish
    assert 'event_type="scan.completed"' in finish
    assert finish.index("UPDATE scans SET status = 'completed'") < finish.index(
        "INSERT INTO audit_events"
    )


def test_scan_failure_distinguishes_retry_from_terminal_failure():
    source = (ROOT / "apps/api/zyron_api/persistence/queue.py").read_text()
    fail = source.split("async def fail_scan", 1)[1]
    assert "RETURNING requested_by, status, attempt_count" in fail
    assert 'event_type = "scan.failed" if final_status == "failed" else "scan.retry_scheduled"' in fail
    assert "INSERT INTO audit_events" in fail
    assert "await enqueue_event(" in fail


def test_worker_transitions_remain_lease_fenced():
    source = (ROOT / "apps/api/zyron_api/persistence/queue.py").read_text()
    for function in ("async def finish_scan", "async def fail_scan"):
        body = source.split(function, 1)[1]
        assert "lease_owner = %s" in body
        assert "lease_expires_at > NOW()" in body
