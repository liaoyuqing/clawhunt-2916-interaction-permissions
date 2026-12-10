"""FastAPI dependencies: identity, permission guards, DB session."""

from __future__ import annotations

import secrets
from collections.abc import Callable
from typing import Annotated

from fastapi import Depends, Header
from sqlalchemy.orm import Session

from crm.config import Settings, get_settings
from crm.db import get_session
from crm.errors import Forbidden, Unauthenticated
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
)
from crm.security.permissions import Permission


def _verify_gateway_token(token: str | None, settings: Settings) -> None:
    """Reject header-only identities unless the trusted gateway vouched for them.

    The comparison is constant-time and an unset server token rejects every
    request, so a missing INTERACTION_GATEWAY_TOKEN fails closed.
    """

    expected = settings.gateway_token
    if not token or not token.strip():
        raise Unauthenticated(f"missing {HEADER_GATEWAY_TOKEN}")
    if not expected or not secrets.compare_digest(token, expected):
        raise Unauthenticated("invalid gateway token")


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
    if settings.identity_mode == "gateway":
        _verify_gateway_token(x_gateway_token, settings)
    return authenticate(
        user_id=x_user_id,
        org_id=x_org_id,
        roles=x_roles,
        sites=x_sites,
        service_id=x_service_id,
        service_token=x_service_token,
        settings=settings,
    )


def require_permission(permission: Permission) -> Callable[..., Principal]:
    """Dependency factory: authenticated caller holding *permission*.

    Permission checks run before any database lookup, so a caller without the
    permission gets 403 even when the record does not exist; a caller that does
    hold it then gets the same 404 for another org, another site or a missing id.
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


SessionDep = Annotated[Session, Depends(get_session)]
