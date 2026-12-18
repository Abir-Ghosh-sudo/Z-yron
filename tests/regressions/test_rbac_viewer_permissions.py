# Regression test added in PR #39.
from zyron_api.auth.rbac import Permission, Role, has_permissions


def test_viewer_cannot_update_findings_or_manage_agents() -> None:
    assert not has_permissions(
        Role.VIEWER,
        {Permission.FINDING_UPDATE, Permission.AGENT_MANAGE},
    )
