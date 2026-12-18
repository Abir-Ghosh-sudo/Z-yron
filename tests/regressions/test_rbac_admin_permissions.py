# Regression test added in PR #40.
from zyron_api.auth.rbac import Permission, Role, permissions_for


def test_admin_role_has_the_declared_permission_set() -> None:
    assert permissions_for(Role.ADMIN) == frozenset(Permission)
