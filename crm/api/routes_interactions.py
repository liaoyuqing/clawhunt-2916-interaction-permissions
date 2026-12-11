"""Interaction endpoints (12 operations, all behind the permission matrix)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query, Response

from crm.api.deps import (
    SessionDep,
    require_permission,
    require_service,
)
from crm.constants import API_PREFIX, INTERACTION_KINDS
from crm.schemas import (
    BulkInteractionRequest,
    InteractionCreate,
    InteractionUpdate,
    MergeRequest,
)
from crm.security.identity import Principal
from crm.security.permissions import Permission
from crm.services import interactions as service

router = APIRouter(prefix=API_PREFIX, tags=["interactions"])

ReadDep = Annotated[Principal, Depends(require_permission(Permission.READ))]
WriteDep = Annotated[Principal, Depends(require_permission(Permission.WRITE))]
MergeDep = Annotated[Principal, Depends(require_permission(Permission.MERGE))]
ServiceDep = Annotated[Principal, Depends(require_service)]


@router.get("/stats")
def interaction_statistics(principal: ReadDep, session: SessionDep):
    return service.statistics(session, principal)


@router.get("")
def list_interactions(
    principal: ReadDep,
    session: SessionDep,
    site_id: uuid.UUID | None = None,
    contact_id: uuid.UUID | None = None,
    kind: str | None = Query(default=None, pattern="^(" + "|".join(INTERACTION_KINDS) + ")$"),
    owner_user_id: uuid.UUID | None = None,
    occurred_from: datetime | None = None,
    occurred_to: datetime | None = None,
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
):
    filters = {
        "site_id": site_id,
        "contact_id": contact_id,
        "kind": kind,
        "owner_user_id": owner_user_id,
        "occurred_from": occurred_from,
        "occurred_to": occurred_to,
    }
    return service.list_interactions(
        session, principal, limit=limit, offset=offset, filters=filters
    )


@router.get("/search")
def search_interactions(
    principal: ReadDep,
    session: SessionDep,
    q: str = Query(min_length=2, max_length=100),
):
    return service.search_interactions(session, principal, q)


@router.get("/timeline")
def interaction_timeline(
    principal: ReadDep,
    session: SessionDep,
    contact_id: uuid.UUID,
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
):
    return service.timeline(
        session, principal, contact_id=contact_id, limit=limit, offset=offset
    )


@router.get("/duplicates")
def interaction_duplicates(
    principal: ReadDep,
    session: SessionDep,
    contact_id: uuid.UUID | None = None,
    site_id: uuid.UUID | None = None,
    window_minutes: int | None = Query(default=None, ge=1, le=10080),
):
    return service.duplicate_groups(
        session, principal, contact_id=contact_id, site_id=site_id, window_minutes=window_minutes
    )


@router.post("", status_code=201)
def create_interaction(
    payload: InteractionCreate, principal: WriteDep, session: SessionDep
):
    return service.create_interaction(session, principal, payload)


@router.post("/bulk", status_code=201)
def bulk_create_interactions(
    payload: BulkInteractionRequest, principal: ServiceDep, session: SessionDep
):
    return service.bulk_create(session, principal, payload)


@router.post("/merge")
def merge_interactions(payload: MergeRequest, principal: MergeDep, session: SessionDep):
    return service.merge_interactions(session, principal, payload)


@router.get("/{interaction_id}")
def get_interaction(interaction_id: uuid.UUID, principal: ReadDep, session: SessionDep):
    return service.get_detail(session, principal, interaction_id)


@router.get("/{interaction_id}/history")
def get_interaction_history(
    interaction_id: uuid.UUID, principal: ReadDep, session: SessionDep
):
    return service.list_history(session, principal, interaction_id)


@router.patch("/{interaction_id}")
def update_interaction(
    interaction_id: uuid.UUID,
    payload: InteractionUpdate,
    principal: WriteDep,
    session: SessionDep,
):
    return service.update_interaction(session, principal, interaction_id, payload)


@router.delete("/{interaction_id}", status_code=204)
def delete_interaction(
    interaction_id: uuid.UUID, principal: WriteDep, session: SessionDep
) -> Response:
    service.delete_interaction(session, principal, interaction_id)
    return Response(status_code=204)
