"""Header based identity stub for S2-IAM.

Production uses ``INTERACTION_IDENTITY_MODE=gateway`` (the default): every
request must carry the gateway secret, and the gateway is responsible for
stripping caller-supplied X-User-* headers before injecting the trusted ones.
The header-only ``dev`` mode exists solely for local runs and is refused when
``APP_ENV=production`` (see crm.config.Settings.from_env).

Trusted headers (injected by the platform gateway):

* X-Gateway-Token  - shared gateway secret, compared in constant time
* X-User-Id        - caller UUID
* X-Org-Id         - organisation UUID
* X-Roles          - comma separated role codes

Machine callers use a separate credential:

* X-Service-Id     - service identity UUID (no user token)
* X-Service-Token  - shared service secret, compared with INTERACTION_SERVICE_TOKEN

A request carrying both user and service headers is rejected as ambiguous, so a
user token can never be upgraded into a service caller.

Site scope is never taken from a request header. The authoritative site list
lives in the IAM stub below (``iam_site_grants``); a real deployment replaces
it with an IAM lookup keyed by (user_id, org_id).
"""

from __future__ import annotations

import hmac
import uuid
from dataclasses import dataclass, field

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
HEADER_SERVICE_ID = "X-Service-Id"
HEADER_SERVICE_TOKEN = "X-Service-Token"
HEADER_GATEWAY_TOKEN = "X-Gateway-Token"
# Gateway-declared site narrowing. This header is an upper bound only: the
# effective scope is the IAM grant intersected with it (see crm.api.deps).
HEADER_SITES = "X-Sites"


def constant_time_equals(candidate: str | None, expected: str | None) -> bool:
    """Symmetric comparison with no length- or value-dependent early exit.

    An unset candidate, an unset expected value and any mismatch all return
    False.
    """

    if not candidate or not expected:
        return False
    return hmac.compare_digest(candidate, expected)


def verify_gateway_token(token: str | None, expected: str) -> None:
    """Fail closed unless the trusted gateway vouched for the identity headers.

    A missing header is reported as missing; any present-but-unusable token
    takes the single constant_time_equals branch (hmac.compare_digest, the same
    path as the service token) and raises "invalid gateway token", so there is
    no value- or length-dependent early exit.
    """

    if not token or not token.strip():
        raise Unauthenticated(f"missing {HEADER_GATEWAY_TOKEN}")
    if not constant_time_equals(token, expected):
        raise Unauthenticated("invalid gateway token")


def _uuid(raw: str) -> uuid.UUID:
    return uuid.UUID(raw)


@dataclass(frozen=True)
class SiteGrant:
    """Authoritative IAM site grant for one user inside one organisation."""

    org_id: uuid.UUID
    site_ids: frozenset[uuid.UUID] = frozenset()
    all_sites: bool = False


def iam_site_grants() -> dict[uuid.UUID, frozenset[SiteGrant]]:
    """Local IAM stub: the only server-side source of truth for site scope.

    A real deployment replaces this function with an IAM lookup keyed by
    (user_id, org_id). Request headers are never consulted here.
    """

    return {
        _uuid("00000000-0000-4000-8000-000000000001"): frozenset({
            SiteGrant(_uuid("11111111-1111-4111-8111-111111111111"), all_sites=True),
        }),
    }


@dataclass(frozen=True)
class Principal:
    user_id: uuid.UUID
    org_id: uuid.UUID
    roles: frozenset[str]
    site_ids: frozenset[uuid.UUID]
    all_sites: bool
    permissions: frozenset[Permission]
    kind: str = "user"
    granted_sites: frozenset[uuid.UUID] = field(default=frozenset())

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


def resolve_site_scope(
    *,
    org_id: uuid.UUID,
    roles: frozenset[str],
    grant: SiteGrant | None,
) -> tuple[frozenset[uuid.UUID], bool]:
    """Effective site scope: IAM grant for this organisation, narrowest first.

    * org_admin                   -> all_sites inside the organisation only
    * no grant for (user, org)    -> empty frozenset, so scope filters to nothing
    * all_sites grant, other role -> every site the grant names, still org-bound
    * otherwise                   -> the site list IAM issued

    The result never leaves the caller organisation and never widens beyond
    the IAM grant; no request header participates.
    """

    if grant is not None and grant.org_id != org_id:
        grant = None
    if ROLE_ORG_ADMIN in roles:
        return frozenset(), True
    if grant is None:
        return frozenset(), False
    return grant.site_ids, grant.all_sites


def parse_user_principal(
    *,
    user_id: str | None,
    org_id: str | None,
    roles: str | None,
    grants: dict[uuid.UUID, frozenset[SiteGrant]] | None = None,
) -> Principal:
    if user_id is None or not user_id.strip():
        raise Unauthenticated(f"missing {HEADER_USER_ID}")
    if org_id is None or not org_id.strip():
        raise Unauthenticated(f"missing {HEADER_ORG_ID}")

    role_values = frozenset(
        canonical_role(token) for token in (roles or "").split(",") if token.strip()
    )
    parsed_user = _parse_uuid(user_id, HEADER_USER_ID)
    parsed_org = _parse_uuid(org_id, HEADER_ORG_ID)
    table = iam_site_grants() if grants is None else grants
    candidates = table.get(parsed_user, frozenset())
    grant = next((item for item in candidates if item.org_id == parsed_org), None)
    site_ids, all_sites = resolve_site_scope(
        org_id=parsed_org, roles=role_values, grant=grant
    )
    return Principal(
        user_id=parsed_user,
        org_id=parsed_org,
        roles=role_values,
        site_ids=site_ids,
        all_sites=all_sites,
        permissions=permissions_for_roles(role_values),
        kind="user",
        granted_sites=grant.site_ids if grant is not None else frozenset(),
    )


def parse_service_principal(
    *,
    service_id: str | None,
    org_id: str | None,
    service_token: str | None,
    expected_token: str,
    read_enabled: bool = False,
) -> Principal:
    if service_id is None or not service_id.strip():
        raise Unauthenticated(f"missing {HEADER_SERVICE_ID}")
    if org_id is None or not org_id.strip():
        raise Unauthenticated(f"missing {HEADER_ORG_ID}")
    if not service_token or not expected_token:
        raise Unauthenticated("invalid service token")
    if not constant_time_equals(service_token, expected_token):
        raise Unauthenticated("invalid service token")
    # The permission matrix grants service bulk_write only, so reading is denied
    # by default. read_enabled is the deployment opt-in for a read-capable
    # synchronisation account: the principal then holds crm.interaction.read and
    # is organisation-wide, but still bound to its own org by the scope helper,
    # and the write routes keep requiring crm.interaction.write, which the
    # service role never holds.
    permissions = permissions_for_roles({ROLE_SERVICE})
    if read_enabled:
        permissions = permissions | frozenset({Permission.READ})
    return Principal(
        user_id=_parse_uuid(service_id, HEADER_SERVICE_ID),
        org_id=_parse_uuid(org_id, HEADER_ORG_ID),
        roles=frozenset({ROLE_SERVICE}),
        site_ids=frozenset(),
        all_sites=read_enabled,
        permissions=permissions,
        kind="service",
    )


def authenticate(
    *,
    user_id: str | None,
    org_id: str | None,
    roles: str | None,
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
            read_enabled=settings.service_read_enabled,
        )
    return parse_user_principal(user_id=user_id, org_id=org_id, roles=roles)
