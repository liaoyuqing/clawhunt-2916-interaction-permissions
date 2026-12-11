"""Business logic for interaction records.

Every read path goes through apply_interaction_scope; every write path first
loads the record through the same scope and then applies the owner/manage rule.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from sqlalchemy import Select, func, select
from sqlalchemy.orm import Session

from crm.config import get_settings
from crm.constants import INTERACTION_KINDS
from crm.errors import Forbidden, NotFound, Unprocessable
from crm.models import Interaction, InteractionRevision, utcnow
from crm.schemas import BulkInteractionRequest, InteractionCreate, InteractionUpdate, MergeRequest
from crm.security.identity import Principal
from crm.security.permissions import Permission
from crm.security.scopes import (
    apply_interaction_scope,
    get_interaction,
    get_interactions,
    require_site_in_scope,
)

SEARCH_LIMIT = 50
DUPLICATE_GROUP_LIMIT = 50


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def serialize(record: Interaction) -> dict[str, Any]:
    return {
        "id": str(record.id),
        "org_id": str(record.org_id),
        "site_id": str(record.site_id),
        "contact_id": str(record.contact_id),
        "kind": record.kind,
        "subject": record.subject,
        "minutes": record.minutes,
        "owner_user_id": str(record.owner_user_id),
        "occurred_at": _iso(record.occurred_at),
        "created_at": _iso(record.created_at),
        "created_by": str(record.created_by),
        "updated_at": _iso(record.updated_at),
        "updated_by": str(record.updated_by),
    }


def _snapshot(record: Interaction) -> dict[str, Any]:
    return {
        "contact_id": str(record.contact_id),
        "site_id": str(record.site_id),
        "kind": record.kind,
        "subject": record.subject,
        "minutes": record.minutes,
        "owner_user_id": str(record.owner_user_id),
        "occurred_at": _iso(record.occurred_at),
        "deleted_at": _iso(record.deleted_at),
    }


def record_revision(
    session: Session,
    *,
    record: Interaction,
    action: str,
    actor: Principal,
    changed_fields: Iterable[str] = (),
) -> InteractionRevision:
    revision = InteractionRevision(
        interaction_id=record.id,
        org_id=record.org_id,
        site_id=record.site_id,
        action=action,
        actor_id=actor.user_id,
        actor_kind=actor.kind,
        changed_fields=list(changed_fields),
        snapshot=_snapshot(record),
        created_by=actor.user_id,
    )
    session.add(revision)
    return revision


def _require_manage_or_owner(user: Principal, record: Interaction) -> None:
    """Ownership rule for update/delete: AC2 lives here.

    org_admin and ops_manager hold crm.interaction.manage and may change any
    record in scope; account_manager and sales only what they own; anyone else
    is 403 owner_only, never 404.
    """

    if user.can(Permission.MANAGE):
        return
    if record.owner_user_id == user.user_id:
        return
    raise Forbidden(
        "only the record owner or a manager may change this interaction",
        code="owner_only",
        details={"required": Permission.MANAGE.value},
    )


def create_interaction(session: Session, user: Principal, payload: InteractionCreate) -> dict[str, Any]:
    require_site_in_scope(user, payload.site_id)
    now = utcnow()
    record = Interaction(
        org_id=user.org_id,
        site_id=payload.site_id,
        contact_id=payload.contact_id,
        kind=payload.kind,
        subject=payload.subject,
        minutes=payload.minutes,
        owner_user_id=user.user_id,
        occurred_at=payload.occurred_at or now,
        created_by=user.user_id,
        updated_by=user.user_id,
    )
    session.add(record)
    session.flush()
    record_revision(session, record=record, action="create", actor=user)
    session.commit()
    return serialize(record)


def _filtered_query(user: Principal, filters: dict[str, Any]) -> Select:
    query = apply_interaction_scope(select(Interaction), user)
    if filters.get("site_id") is not None:
        if not user.all_sites and filters["site_id"] not in user.site_ids:
            raise Forbidden(
                "site is outside your data scope",
                code="site_out_of_scope",
                details={"site_id": str(filters["site_id"])},
            )
        query = query.where(Interaction.site_id == filters["site_id"])
    if filters.get("contact_id") is not None:
        query = query.where(Interaction.contact_id == filters["contact_id"])
    if filters.get("kind") is not None:
        query = query.where(Interaction.kind == filters["kind"])
    if filters.get("owner_user_id") is not None:
        query = query.where(Interaction.owner_user_id == filters["owner_user_id"])
    if filters.get("occurred_from") is not None:
        query = query.where(Interaction.occurred_at >= filters["occurred_from"])
    if filters.get("occurred_to") is not None:
        query = query.where(Interaction.occurred_at <= filters["occurred_to"])
    return query


def list_interactions(
    session: Session,
    user: Principal,
    *,
    limit: int,
    offset: int,
    filters: dict[str, Any],
) -> dict[str, Any]:
    query = _filtered_query(user, filters)
    total = session.scalar(query.with_only_columns(func.count()).order_by(None)) or 0
    page = query.order_by(Interaction.occurred_at.desc(), Interaction.id.desc()).limit(limit).offset(offset)
    return {
        "items": [serialize(item) for item in session.scalars(page)],
        "total": int(total),
        "limit": limit,
        "offset": offset,
    }


def statistics(session: Session, user: Principal) -> dict[str, Any]:
    """Counts per kind over the caller's scope; out-of-scope rows never appear.

    The scope is applied first, so the totals are "what this caller may see",
    not "what the organisation stores": a sales user in one site must not be
    able to infer another site's volume from a count.
    """

    scoped = apply_interaction_scope(select(Interaction), user).subquery()
    rows = session.execute(
        select(scoped.c.kind, func.count()).group_by(scoped.c.kind)
    ).all()
    by_kind = {kind: int(count) for kind, count in rows}
    for kind in INTERACTION_KINDS:
        by_kind.setdefault(kind, 0)
    return {
        "total": sum(by_kind.values()),
        "by_kind": dict(sorted(by_kind.items())),
    }


def get_detail(session: Session, user: Principal, interaction_id: uuid.UUID) -> dict[str, Any]:
    return serialize(get_interaction(session, user, interaction_id))


def list_history(
    session: Session, user: Principal, interaction_id: uuid.UUID
) -> dict[str, Any]:
    get_interaction(session, user, interaction_id)  # 404 before any revision query
    query = (
        select(InteractionRevision)
        .where(
            InteractionRevision.interaction_id == interaction_id,
            InteractionRevision.org_id == user.org_id,
            InteractionRevision.deleted_at.is_(None),
        )
        .order_by(InteractionRevision.occurred_at.desc())
    )
    items = [
        {
            "id": str(item.id),
            "action": item.action,
            "actor_id": str(item.actor_id),
            "actor_kind": item.actor_kind,
            "changed_fields": item.changed_fields,
            "snapshot": item.snapshot,
            "occurred_at": _iso(item.occurred_at),
        }
        for item in session.scalars(query)
    ]
    return {"items": items, "total": len(items)}


def update_interaction(
    session: Session,
    user: Principal,
    interaction_id: uuid.UUID,
    payload: InteractionUpdate,
) -> dict[str, Any]:
    record = get_interaction(session, user, interaction_id)
    _require_manage_or_owner(user, record)
    changes = payload.model_dump(exclude_unset=True)
    if "site_id" in changes and changes["site_id"] is not None:
        require_site_in_scope(user, changes["site_id"])
    changed: list[str] = []
    for field, value in changes.items():
        if value is None and field != "minutes":
            continue
        if getattr(record, field) != value:
            setattr(record, field, value)
            changed.append(field)
    if changed:
        record.updated_by = user.user_id
        record.updated_at = utcnow()
        record_revision(
            session, record=record, action="update", actor=user, changed_fields=changed
        )
        session.commit()
    return serialize(record)


def delete_interaction(session: Session, user: Principal, interaction_id: uuid.UUID) -> None:
    record = get_interaction(session, user, interaction_id)
    _require_manage_or_owner(user, record)
    record.deleted_at = utcnow()
    record.updated_by = user.user_id
    record.updated_at = record.deleted_at
    record_revision(session, record=record, action="delete", actor=user)
    session.commit()


def search_interactions(
    session: Session, user: Principal, q: str, limit: int = SEARCH_LIMIT
) -> dict[str, Any]:
    query = apply_interaction_scope(select(Interaction), user).where(
        Interaction.subject.icontains(q, autoescape=True)
        | Interaction.minutes.icontains(q, autoescape=True)
    )
    query = query.order_by(Interaction.occurred_at.desc()).limit(limit)
    items = []
    for record in session.scalars(query):
        items.append(
            {
                "id": str(record.id),
                "site_id": str(record.site_id),
                "subject": record.subject,
                "snippet": _snippet(record, q),
                "occurred_at": _iso(record.occurred_at),
            }
        )
    return {"items": items, "total": len(items)}


def _snippet(record: Interaction, q: str, context: int = 40) -> str:
    source = record.minutes or ""
    lowered = source.lower()
    index = lowered.find(q.lower())
    if index < 0:
        source = record.subject
        lowered = source.lower()
        index = lowered.find(q.lower())
    if index < 0:
        return ""
    start = max(0, index - context)
    end = min(len(source), index + len(q) + context)
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(source) else ""
    return prefix + source[start:end] + suffix


def timeline(
    session: Session,
    user: Principal,
    *,
    contact_id: uuid.UUID,
    limit: int,
    offset: int,
) -> dict[str, Any]:
    query = _filtered_query(user, {"contact_id": contact_id})
    total = session.scalar(query.with_only_columns(func.count()).order_by(None)) or 0
    page = query.order_by(Interaction.occurred_at.desc(), Interaction.id.desc()).limit(limit).offset(offset)
    return {
        "items": [serialize(item) for item in session.scalars(page)],
        "total": int(total),
        "limit": limit,
        "offset": offset,
    }


def duplicate_groups(
    session: Session,
    user: Principal,
    *,
    contact_id: uuid.UUID | None = None,
    site_id: uuid.UUID | None = None,
    window_minutes: int | None = None,
) -> dict[str, Any]:
    window = window_minutes or get_settings().duplicate_window_minutes
    filters: dict[str, Any] = {}
    if contact_id is not None:
        filters["contact_id"] = contact_id
    if site_id is not None:
        filters["site_id"] = site_id
    query = _filtered_query(user, filters).order_by(Interaction.contact_id, Interaction.occurred_at)
    buckets: dict[tuple[uuid.UUID, str], list[Interaction]] = defaultdict(list)
    for record in session.scalars(query):
        buckets[(record.contact_id, record.kind)].append(record)

    groups = []
    for (contact, kind), records in buckets.items():
        records.sort(key=lambda item: item.occurred_at)
        current: list[Interaction] = []
        for record in records:
            if current and record.occurred_at - current[-1].occurred_at > timedelta(minutes=window):
                if len(current) > 1:
                    groups.append(current)
                current = []
            current.append(record)
        if len(current) > 1:
            groups.append(current)

    groups.sort(key=lambda group: (-len(group), group[0].occurred_at))
    payload = [
        {
            "contact_id": str(group[0].contact_id),
            "kind": group[0].kind,
            "count": len(group),
            "interaction_ids": [str(item.id) for item in group],
            "site_ids": sorted({str(item.site_id) for item in group}),
            "first_occurred_at": _iso(group[0].occurred_at),
            "last_occurred_at": _iso(group[-1].occurred_at),
            "window_minutes": window,
        }
        for group in groups[:DUPLICATE_GROUP_LIMIT]
    ]
    return {"groups": payload, "total_groups": len(payload)}


def bulk_create(
    session: Session, user: Principal, payload: BulkInteractionRequest
) -> dict[str, Any]:
    settings = get_settings()
    if user.is_service is False:
        raise Forbidden(
            "bulk writes are only available to service callers",
            code="service_only",
        )
    if len(payload.items) > settings.max_bulk_items:
        raise Unprocessable(
            f"at most {settings.max_bulk_items} items per bulk request",
            code="bulk_limit_exceeded",
            details={"max": settings.max_bulk_items},
        )
    now = utcnow()
    created = []
    for item in payload.items:
        record = Interaction(
            org_id=user.org_id,
            site_id=item.site_id,
            contact_id=item.contact_id,
            kind=item.kind,
            subject=item.subject,
            minutes=item.minutes,
            owner_user_id=item.owner_user_id,
            occurred_at=item.occurred_at or now,
            created_by=user.user_id,
            updated_by=user.user_id,
        )
        session.add(record)
        session.flush()
        record_revision(session, record=record, action="bulk_create", actor=user)
        created.append(record)
    session.commit()
    return {"created": len(created), "ids": [str(item.id) for item in created]}


def merge_interactions(session: Session, user: Principal, payload: MergeRequest) -> dict[str, Any]:
    if payload.target_id in payload.source_ids:
        raise Unprocessable(
            "target_id must not also be a source_id",
            code="validation_failed",
            details={"target_id": str(payload.target_id)},
        )
    target = get_interaction(session, user, payload.target_id)
    sources = get_interactions(session, user, payload.source_ids)
    if len(sources) != len(set(payload.source_ids)):
        raise NotFound("one or more source interactions were not found", code="interaction_not_found")

    now = utcnow()
    for source in sources:
        if source.id == target.id:
            continue
        source.deleted_at = now
        source.updated_at = now
        source.updated_by = user.user_id
        record_revision(
            session,
            record=source,
            action="merged_into",
            actor=user,
            changed_fields=["deleted_at"],
        )
    target.updated_at = now
    target.updated_by = user.user_id
    record_revision(
        session,
        record=target,
        action="merge",
        actor=user,
        changed_fields=["merged_sources"],
    )
    session.commit()
    return {
        "target_id": str(target.id),
        "merged_sources": [str(item.id) for item in sources],
        "merged": len(sources),
    }
