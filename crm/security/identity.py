"""Header based identity stub for S2-IAM.

Production uses ``INTERACTION_IDENTITY_MODE=gateway`` (the default): every
request must carry the gateway secret, and the gateway is responsible for
stripping caller-supplied X-User-* headers before injecting the trusted ones.
The header-only ``dev`` mode exists solely for local runs and is refused when
``APP_ENV=production`` (see crm.config.Settings.from_env).

Trusted headers (injected by the platform gateway):

* X-Gateway-Token  - shared gateway secret (gateway mode only)
* X-User-Id        - caller UUID
* X-Org-Id         - organisation UUID
* X-Roles          - comma separated role codes
* X-Sites          - comma separated site UUIDs; "*" is only accepted for org_admin

Machine callers use a separate credential:

* X-Service-Id     - service identity UUID (no user token)
* X-Service-Token  - shared service secret, compared with INTERACTION_SERVICE_TOKEN

A request carrying both user and service headers is rejected as ambiguous, so a
user token can never be upgraded into a service caller.
"""

from __future__ import annotations

import secrets
import uuid
from dataclasses import dataclass

from crm.config import Settings
from crm.errors import Unauthenticated
from crm.security.permissions import (
    ROLE_ORG_ADMIN,
    ROLE_SERVICE,
    Permission,
    permissions_for_roles,
    canonical_role,
)

HEADER_USER_ID = "X-User-Id"
HEADER_ORG_ID = "X-Org-Id"
HEADER_ROLES = "X-Roles"
HEADER_SITES = "X-Sites"
HEADER_SERVICE_ID = "X-Service-Id"
HEADER_SERVICE_TOKEN = "X-Service-Token"
HEADER_GATEWAY_TOKEN = "X-Gateway-Token"

ALL_SITES_TOKEN = "*"


@dataclass(frozen=True)
class Principal:
    user_id: uuid.UUID
    org_id: uuid.UUID
    roles: frozenset[str]
    site_ids: frozenset[uuid.UUID]
    all_sites: bool
    permissions: frozenset[Permission]
    kind: str = "user"

    @property
    def is_service(self) -> bool:
        return self.kind == "service"

    def can(self, permission: Permission) -> bool:
        return permission in self.permissions

    def can_access_site(self, site_id: uuid.UUID) -> bool:
        return self.all_sites or site_id in self.site_ids


def _parse_uuid(raw: str, header: str) -> uuid.UUID:
    try:
        return uuid.UUID(raw.strip())
    except (TypeError, ValueError) as exc:
        raise Unauthenticated(f"{header} is not a valid UUID") from exc


def _parse_sites(raw: str) -> tuple[frozenset[uuid.UUID], bool]:
    tokens = [token.strip() for token in raw.split(",") if token.strip()]
    if not tokens:
        return frozenset(), False
    if ALL_SITES_TOKEN in tokens:
        return frozenset(), True
    sites = set()
    for token in tokens:
        try:
            sites.add(uuid.UUID(token))
        except ValueError as exc:
            raise Unauthenticated(f"{HEADER_SITES} contains an invalid UUID") from exc
    return frozenset(sites), False


def parse_user_principal(
    *,
    user_id: str | None,
    org_id: str | None,
    roles: str | None,
    sites: str | None,
) -> Principal:
    if user_id is None or not user_id.strip():
        raise Unauthenticated(f"missing {HEADER_USER_ID}")
    if org_id is None or not org_id.strip():
        raise Unauthenticated(f"missing {HEADER_ORG_ID}")
    if sites is None or not sites.strip():
        raise Unauthenticated(f"missing {HEADER_SITES}")

    role_values = frozenset(
        canonical_role(token) for token in (roles or "").split(",") if token.strip()
    )
    site_ids, all_sites = _parse_sites(sites)
    # org_admin is explicitly exempt from site scope. Every other role only sees
    # the sites IAM listed; a literal "*" would be an all-sites grant, so it is
    # refused unless the caller is org_admin.
    if ROLE_ORG_ADMIN in role_values:
        all_sites = True
    elif all_sites:
        raise Unauthenticated(f"{HEADER_SITES} '*' is only valid for org_admin")
    return Principal(
        user_id=_parse_uuid(user_id, HEADER_USER_ID),
        org_id=_parse_uuid(org_id, HEADER_ORG_ID),
        roles=role_values,
        site_ids=site_ids,
        all_sites=all_sites,
        permissions=permissions_for_roles(role_values),
        kind="user",
    )


def parse_service_principal(
    *,
    service_id: str | None,
    org_id: str | None,
    service_token: str | None,
    expected_token: str,
) -> Principal:
    if service_id is None or not service_id.strip():
        raise Unauthenticated(f"missing {HEADER_SERVICE_ID}")
    if org_id is None or not org_id.strip():
        raise Unauthenticated(f"missing {HEADER_ORG_ID}")
    if not service_token or not expected_token:
        raise Unauthenticated("invalid service token")
    if not secrets.compare_digest(service_token, expected_token):
        raise Unauthenticated("invalid service token")
    return Principal(
        user_id=_parse_uuid(service_id, HEADER_SERVICE_ID),
        org_id=_parse_uuid(org_id, HEADER_ORG_ID),
        roles=frozenset({ROLE_SERVICE}),
        site_ids=frozenset(),
        all_sites=False,
        permissions=permissions_for_roles({ROLE_SERVICE}),
        kind="service",
    )


def authenticate(
    *,
    user_id: str | None,
    org_id: str | None,
    roles: str | None,
    sites: str | None,
    service_id: str | None,
    service_token: str | None,
    settings: Settings,
) -> Principal:
    has_user = bool(user_id and user_id.strip())
    has_service = bool(service_id and service_id.strip())
    if has_user and has_service:
        raise Unauthenticated("ambiguous identity: user and service headers together")
    if has_service:
        return parse_service_principal(
            service_id=service_id,
            org_id=org_id,
            service_token=service_token,
            expected_token=settings.service_token,
        )
    return parse_user_principal(user_id=user_id, org_id=org_id, roles=roles, sites=sites)
