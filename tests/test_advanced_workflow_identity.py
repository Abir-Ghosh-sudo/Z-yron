from uuid import UUID

from zyron_api.scans.advanced_router import _new_workflow_id


def test_advanced_workflow_identity_is_allocated_before_execution() -> None:
    scan_id = UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")

    first = _new_workflow_id(scan_id, 17)
    second = _new_workflow_id(scan_id, 17)

    assert first.startswith(f"{scan_id}:17:")
    assert second.startswith(f"{scan_id}:17:")
    assert first != second
    assert len(first.rsplit(":", 1)[1]) == 32
