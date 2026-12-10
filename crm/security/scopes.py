"""Organisation and site data scope for interaction records.

Check ordering is deliberate:

1. authentication (dependency) -> 401
2. permission (route dependency) -> 403
3. scoped lookup (org + site + not deleted) -> 404 for every miss

A caller must not be able to tell "another site" from "another organisation"
from "does not exist": all three produce the same 404 payload.
"""

from __future__ import annotations

import uuid

from sqlalchemy import Select, false, select
from sqlalchemy.orm import Session

from crm.errors import Forbidden, NotFound
from crm.models import Interaction
from crm.security.identity import Principal
from crm.security.permissions import Permission


def apply_interaction_scope(query: Select, user: Principal) -> Select:
    """Restrict an Interaction query to the caller's organisation and sites.

    Service identities never read interaction records; they are rejected here as
    well as at the route permission layer so a missed dependency cannot leak data.
    """

    if user.is_service:
        raise Forbidden(
            "service identities cannot read interaction records",
            code="permission_denied",
            details={"required": Permission.READ.value},
        )
    query = query.where(Interaction.org_id == user.org_id)
    query = query.where(Interaction.deleted_at.is_(None))
    if not user.all_sites:
        if not user.site_ids:
            query = query.where(false())
        else:
            query = query.where(Interaction.site_id.in_(user.site_ids))
    return query


def require_site_in_scope(user: Principal, site_id: uuid.UUID) -> None:
    if user.is_service:
        raise Forbidden(
            "service identities cannot write interaction records through user routes",
            code="permission_denied",
        )
    if not user.can_access_site(site_id):
        raise Forbidden(
            "site is outside your data scope",
            code="site_out_of_scope",
            details={"site_id": str(site_id)},
        )


def get_interaction(session: Session, user: Principal, interaction_id: uuid.UUID) -> Interaction:
    query = apply_interaction_scope(
        select(Interaction).where(Interaction.id == interaction_id), user
    )
    record = session.scalar(query)
    if record is None:
        raise NotFound("interaction not found", code="interaction_not_found")
    return record


def get_interactions(
    session: Session, user: Principal, interaction_ids: list[uuid.UUID]
) -> list[Interaction]:
    if not interaction_ids:
        return []
    query = apply_interaction_scope(
        select(Interaction).where(Interaction.id.in_(interaction_ids)), user
    )
    return list(session.scalars(query))
