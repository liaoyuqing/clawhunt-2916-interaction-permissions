"""Permission codes and the role catalogue used by the IAM stub.

S2-IAM is expected to hand this module a role list; the mapping to the seven
fixture roles lives here and is mirrored by crm/permissions/matrix/interaction.yaml
(the test suite fails if the two drift).
"""

from __future__ import annotations

from collections.abc import Iterable
from enum import Enum
from types import MappingProxyType
from typing import Mapping


class Permission(str, Enum):
    READ = "crm.interaction.read"
    WRITE = "crm.interaction.write"
    MANAGE = "crm.interaction.manage"
    MERGE = "crm.interaction.merge"
    BULK_WRITE = "crm.interaction.bulk_write"


ALL_PERMISSIONS: frozenset[Permission] = frozenset(Permission)

ROLE_ORG_ADMIN = "org_admin"
ROLE_OPS_MANAGER = "ops_manager"
ROLE_ACCOUNT_MANAGER = "account_manager"
ROLE_SALES = "sales"
ROLE_FINANCE = "finance"
ROLE_VIEWER = "viewer"
ROLE_SERVICE = "service"

ROLES: tuple[str, ...] = (
    ROLE_ORG_ADMIN,
    ROLE_OPS_MANAGER,
    ROLE_ACCOUNT_MANAGER,
    ROLE_SALES,
    ROLE_FINANCE,
    ROLE_VIEWER,
    ROLE_SERVICE,
)

#: Default role -> permission mapping required by the work order.
ROLE_PERMISSIONS: Mapping[str, frozenset[Permission]] = MappingProxyType(
    {
        ROLE_ORG_ADMIN: frozenset(
            {Permission.READ, Permission.WRITE, Permission.MANAGE, Permission.MERGE}
        ),
        ROLE_OPS_MANAGER: frozenset(
            {Permission.READ, Permission.WRITE, Permission.MANAGE, Permission.MERGE}
        ),
        ROLE_ACCOUNT_MANAGER: frozenset({Permission.READ, Permission.WRITE}),
        ROLE_SALES: frozenset({Permission.READ, Permission.WRITE}),
        ROLE_FINANCE: frozenset(),
        ROLE_VIEWER: frozenset({Permission.READ}),
        ROLE_SERVICE: frozenset({Permission.BULK_WRITE}),
    }
)

#: Role codes that S2-IAM may send instead of the local canonical names.
ROLE_ALIASES: Mapping[str, str] = MappingProxyType(
    {
        "crm_org_admin": ROLE_ORG_ADMIN,
        "crm_ops_manager": ROLE_OPS_MANAGER,
        "crm_account_manager": ROLE_ACCOUNT_MANAGER,
        "crm_sales": ROLE_SALES,
        "crm_finance": ROLE_FINANCE,
        "crm_viewer": ROLE_VIEWER,
        "crm_service": ROLE_SERVICE,
        "operations_manager": ROLE_OPS_MANAGER,
    }
)


def canonical_role(role: str) -> str:
    value = role.strip().lower()
    return ROLE_ALIASES.get(value, value)


def permissions_for_roles(roles: Iterable[str]) -> frozenset[Permission]:
    granted: set[Permission] = set()
    for role in roles:
        granted.update(ROLE_PERMISSIONS.get(canonical_role(role), frozenset()))
    return frozenset(granted)


def has_permission(roles: Iterable[str], permission: Permission) -> bool:
    return permission in permissions_for_roles(roles)
