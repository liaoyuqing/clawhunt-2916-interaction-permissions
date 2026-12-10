"""FastAPI dependencies: identity, permission guards, DB session."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from dataclasses import replace
from typing import Annotated

from fastapi import Depends, Header
from sqlalchemy.orm import Session

from crm.config import Settings, get_settings
from crm.db import get_session
from crm.errors import Forbidden
from crm.security.identity import (
    HEADER_GATEWAY_TOKEN,
    HEADER_ORG_ID,
    HEADER_ROLES,
    HEADER_SERVICE_ID,
    HEADER_SERVICE_TOKEN,
    HEADER_SITES,
    HEADER_USER_ID,
    Principal,
    authenticate,
    verify_gateway_token,
)
from crm.security.permissions import Permission


def _verify_gateway_token(token: str | None, settings: Settings) -> None:
    """Reject header-only identities unless the trusted gateway vouched for them.

    Thin wrapper kept for compatibility: the constant-time comparison lives in
    crm.security.identity.verify_gateway_token.
    """

    verify_gateway_token(token, settings.gateway_token)


def get_principal(
    x_user_id: Annotated[str | None, Header(alias=HEADER_USER_ID)] = None,
    x_org_id: Annotated[str | None, Header(alias=HEADER_ORG_ID)] = None,
    x_roles: Annotated[str | None, Header(alias=HEADER_ROLES)] = None,
    x_sites: Annotated[str | None, Header(alias=HEADER_SITES)] = None,
    x_service_id: Annotated[str | None, Header(alias=HEADER_SERVICE_ID)] = None,
    x_service_token: Annotated[str | None, Header(alias=HEADER_SERVICE_TOKEN)] = None,
    x_gateway_token: Annotated[str | None, Header(alias=HEADER_GATEWAY_TOKEN)] = None,
    settings: Settings = Depends(get_settings),
) -> Principal:
    """Authenticate the caller, then narrow its scope to the IAM grant.

    X-Sites is the gateway-declared upper bound only: it can shrink the scope
    below the IAM grant but never widen it. A gateway header naming a site the
    IAM stub did not issue for (user, org) is rejected with 403 before any
    database access. Omitting X-Sites means "use the full IAM grant".
    """

    if settings.identity_mode == "gateway":
        _verify_gateway_token(x_gateway_token, settings)
    principal = authenticate(
        user_id=x_user_id,
        org_id=x_org_id,
        roles=x_roles,
        service_id=x_service_id,
        service_token=x_service_token,
        settings=settings,
    )
    if x_sites is not None and not principal.is_service:
        declared = _parse_gateway_sites(x_sites)
        return _narrowed_site_scope(principal, declared)
    return principal


def require_permission(permission: Permission) -> Callable[..., Principal]:
    """Dependency factory: authenticated caller holding *permission*.

    The permission check runs before any database lookup, so a caller without it
    gets 403 even when the record does not exist.
    """

    def dependency(principal: Principal = Depends(get_principal)) -> Principal:
        if not principal.can(permission):
            raise Forbidden(
                "permission denied",
                code="permission_denied",
                details={"required": permission.value},
            )
        return principal

    return dependency


def require_service(principal: Principal = Depends(get_principal)) -> Principal:
    """Only machine callers may reach the bulk endpoint; user tokens are 403."""

    if not principal.is_service or not principal.can(Permission.BULK_WRITE):
        raise Forbidden(
            "bulk writes are only available to service callers",
            code="service_only",
            details={"required": Permission.BULK_WRITE.value},
        )
    return principal


def _parse_gateway_sites(raw: str) -> frozenset[uuid.UUID]:
    """Parse a gateway-declared site list into UUIDs (empty stays empty).

    A malformed gateway header is a scope violation rather than an
    authentication failure: the identity itself is already trusted.
    """

    tokens = [token.strip() for token in raw.split(",") if token.strip()]
    if not tokens:
        return frozenset()
    sites = set()
    for token in tokens:
        try:
            sites.add(uuid.UUID(token))
        except ValueError:
            raise Forbidden(
                f"{HEADER_SITES} contains an invalid site identifier",
                code="site_out_of_scope",
                details={"header": HEADER_SITES},
            )
    return frozenset(sites)


def _narrowed_site_scope(
    principal: Principal, declared: frozenset[uuid.UUID]
) -> Principal:
    """Apply the gateway-declared sites as an upper bound on the IAM grant.

    X-Sites is never a scope source: it is only an upper bound on the IAM grant.
    A site IAM never issued for (user, org) is 403 site_out_of_scope, because
    that is a claim of authority the caller does not hold. An empty declaration
    is not such a claim: it is a bounded narrowing to "no sites", so the
    effective site set becomes empty and the normal scope rules take over -
    list, search, timeline, duplicates and statistics answer 200 with zero rows,
    while detail and history answer 404 interaction_not_found. A 403 therefore
    survives in exactly two places: the role lacks the endpoint permission, and
    a write explicitly names a site outside the scope.
    """

    outside = declared - principal.granted_sites
    if outside:
        raise Forbidden(
            f"{HEADER_SITES} names a site outside the IAM grant",
            code="site_out_of_scope",
            details={"header": HEADER_SITES},
        )
    if principal.all_sites:
        if not declared:
            return principal
        return replace(principal, site_ids=declared, all_sites=False)
    return replace(principal, site_ids=declared)


SessionDep = Annotated[Session, Depends(get_session)]
