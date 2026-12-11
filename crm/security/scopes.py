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

    The service rejection is the very first statement, before any predicate is
    added: the permission matrix grants service crm.interaction.bulk_write only,
    so a service identity must be refused outright instead of being given a
    query that happens to return nothing. An empty result would look like "no
    data" and hide the fact that the caller had no authority to ask at all.

    INTERACTION_SERVICE_READ_ENABLED is the single deployment opt-in that gives
    a synchronisation account crm.interaction.read. When it is on, the service
    principal falls through to the same org and site predicates as everyone
    else, so it still sees its own organisation only; the write routes stay
    closed because they require crm.interaction.write, which service never
    holds.

    Predicates in order: org_id == user.org_id and deleted_at IS NULL (always),
    then site_id IN user.site_ids unless the caller is all_sites; an empty site
    set compiles to false(), so "no sites" hides everything, not nothing.

    The site set itself comes from IAM only (resolve_site_scope); a gateway
    X-Sites declaration can narrow an org_admin to an explicit subset before
    this runs, but it can never widen the grant.
    """

    if user.is_service and not user.can(Permission.READ):
        raise Forbidden(
            "service identities cannot read interaction records",
            code="permission_denied",
            details={"required": Permission.READ.value},
        )
    # org_admin 是唯一的 all_sites 主体：跳过 site_id 谓词，但保留 org_id 与 deleted_at IS NULL，因此可见本组织内全部场地、不可见组织外任何场地。
    query = query.where(Interaction.org_id == user.org_id)
    query = query.where(Interaction.deleted_at.is_(None))
    if not user.all_sites:
        if not user.site_ids:
            query = query.where(false())
        else:
            query = query.where(Interaction.site_id.in_(user.site_ids))
    return query


def require_site_in_scope(user: Principal, site_id: uuid.UUID) -> None:
    """Reject a write aimed at a site the caller cannot reach (403, not 404).

    Reads answer 404 for everything outside the scope, but a caller naming an
    explicit target site is worth telling why: a forged or mistyped site is a
    403 site_out_of_scope on org_id alone, so no cross-organisation write can be
    attempted. The site list itself comes from the IAM grant, not from X-Sites.
    """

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
    """Load one record through the scope; every miss is the same 404 payload.

    Another organisation, another site and a nonexistent id are deliberately
    indistinguishable, so a caller cannot probe which ids exist elsewhere.
    """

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
