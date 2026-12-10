"""Bulk write (service only) and merge (org_admin/ops_manager only)."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import func, select

from crm.models import Interaction, InteractionRevision
from tests.helpers import (
    CONTACT_2,
    OTHER_USER,
    SITE_A1,
    SITE_B1,
    USERS,
    bulk_item,
    headers_for,
    insert_interaction,
)

PREFIX = "/api/v1/interactions"


def test_bulk_service_caller_creates_records(client, db_session):
    response = client.post(
        f"{PREFIX}/bulk",
        headers=headers_for("service"),
        json={"items": [bulk_item(subject="first"), bulk_item(subject="second")]},
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["created"] == 2
    assert len(body["ids"]) == 2
    records = list(db_session.scalars(select(Interaction).order_by(Interaction.subject)))
    assert [record.subject for record in records] == ["first", "second"]
    assert {record.org_id for record in records} == {records[0].org_id}
    actions = set(db_session.scalars(select(InteractionRevision.action)))
    assert actions == {"bulk_create"}

    # Service identities have no read permission, so the records are only
    # visible through a normal user with read access.
    listing = client.get(PREFIX, headers=headers_for("org_admin"))
    assert listing.json()["total"] == 2


@pytest.mark.parametrize("role", ["org_admin", "ops_manager", "sales", "viewer", "finance"])
def test_bulk_rejects_every_user_token(client, role: str):
    response = client.post(
        f"{PREFIX}/bulk", headers=headers_for(role), json={"items": [bulk_item()]}
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "service_only"


def test_bulk_rejects_bad_service_token(client):
    headers = headers_for("service")
    headers["X-Service-Token"] = "wrong-token"
    response = client.post(
        f"{PREFIX}/bulk", headers=headers, json={"items": [bulk_item()]}
    )
    assert response.status_code == 401


def test_bulk_limit_is_enforced(client, db_session):
    items = [bulk_item(subject=f"item {index}") for index in range(6)]
    response = client.post(
        f"{PREFIX}/bulk", headers=headers_for("service"), json={"items": items}
    )
    assert response.status_code == 422
    error = response.json()["error"]
    assert error["code"] == "bulk_limit_exceeded"
    assert error["details"]["max"] == 5
    assert db_session.scalar(select(func.count()).select_from(Interaction)) == 0


def test_bulk_requires_at_least_one_item(client):
    response = client.post(
        f"{PREFIX}/bulk", headers=headers_for("service"), json={"items": []}
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_failed"


@pytest.mark.parametrize("role", ["sales", "account_manager", "viewer", "finance"])
def test_merge_is_403_for_roles_without_manage(client, db_session, role: str):
    target = insert_interaction(db_session)
    source = insert_interaction(db_session)
    response = client.post(
        f"{PREFIX}/merge",
        headers=headers_for(role),
        json={"target_id": str(target.id), "source_ids": [str(source.id)]},
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "permission_denied"


@pytest.mark.parametrize("role", ["org_admin", "ops_manager"])
def test_merge_soft_deletes_sources_and_audits_both_sides(client, db_session, role: str):
    target = insert_interaction(db_session, subject="surviving record")
    source = insert_interaction(db_session, subject="duplicate record")
    response = client.post(
        f"{PREFIX}/merge",
        headers=headers_for(role),
        json={"target_id": str(target.id), "source_ids": [str(source.id)]},
    )
    assert response.status_code == 200, response.text
    assert response.json() == {
        "target_id": str(target.id),
        "merged_sources": [str(source.id)],
        "merged": 1,
    }
    assert (
        client.get(f"{PREFIX}/{source.id}", headers=headers_for("org_admin")).status_code
        == 404
    )
    assert (
        client.get(f"{PREFIX}/{target.id}", headers=headers_for("org_admin")).status_code
        == 200
    )
    history = client.get(
        f"{PREFIX}/{target.id}/history", headers=headers_for("org_admin")
    ).json()
    # The fixture rows are inserted directly, so the merge is their only
    # revision; a create revision is covered by the API-driven history test.
    assert [item["action"] for item in history["items"]] == ["merge"]

    source_revision = db_session.scalar(
        select(InteractionRevision).where(
            InteractionRevision.interaction_id == source.id,
            InteractionRevision.action == "merged_into",
        )
    )
    assert source_revision is not None
    assert source_revision.snapshot["deleted_at"] is not None


def test_merge_cannot_cross_the_site_scope(client, db_session):
    target = insert_interaction(db_session, site=SITE_A1)
    source = insert_interaction(db_session, site=SITE_B1)
    response = client.post(
        f"{PREFIX}/merge",
        headers=headers_for("ops_manager"),
        json={"target_id": str(target.id), "source_ids": [str(source.id)]},
    )
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "interaction_not_found"


def test_merge_target_cannot_be_a_source(client, db_session):
    target = insert_interaction(db_session)
    response = client.post(
        f"{PREFIX}/merge",
        headers=headers_for("org_admin"),
        json={"target_id": str(target.id), "source_ids": [str(target.id)]},
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_failed"


def test_merge_rejects_a_missing_source(client, db_session):
    target = insert_interaction(db_session)
    response = client.post(
        f"{PREFIX}/merge",
        headers=headers_for("org_admin"),
        json={"target_id": str(target.id), "source_ids": [str(uuid.uuid4())]},
    )
    assert response.status_code == 404


def test_merge_does_not_leak_a_source_from_another_org(client, db_session):
    from tests.helpers import ORG_B

    target = insert_interaction(db_session, site=SITE_A1)
    source = insert_interaction(db_session, org=ORG_B, site=SITE_A1, contact=CONTACT_2)
    response = client.post(
        f"{PREFIX}/merge",
        headers=headers_for("org_admin"),
        json={"target_id": str(target.id), "source_ids": [str(source.id)]},
    )
    assert response.status_code == 404
    db_session.expire_all()
    assert db_session.get(Interaction, source.id).deleted_at is None
