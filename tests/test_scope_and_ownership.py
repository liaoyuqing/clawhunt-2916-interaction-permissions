"""AC2, AC3, AC4 and the scope/ownership boundary cases.

Every assertion goes through the HTTP API with the IAM header stub; records are
seeded with a separate session so scoping is exercised against real SQL.
"""

from __future__ import annotations

import json
import uuid
from datetime import timedelta

from sqlalchemy import func, select

from crm.models import Interaction
from tests.helpers import (
    CONTACT_1,
    OTHER_USER,
    ORG_B,
    SITE_A1,
    SITE_A2,
    SITE_B1,
    USERS,
    headers_for,
    insert_interaction,
    utcnow,
)

PREFIX = "/api/v1/interactions"


def _detail(client, interaction_id, role: str, sites: str | None = None):
    return client.get(
        f"{PREFIX}/{interaction_id}",
        headers=headers_for(role, sites=sites),
    )


def test_ac2_sales_can_change_own_record_but_gets_403_for_someone_elses(client, db_session):
    other = insert_interaction(db_session, owner=OTHER_USER)
    response = client.patch(
        f"{PREFIX}/{other.id}",
        headers=headers_for("sales"),
        json={"subject": "sales tried to edit"},
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "owner_only"
    assert db_session.get(Interaction, other.id).subject == other.subject

    own = insert_interaction(db_session, owner=USERS["sales"])
    response = client.patch(
        f"{PREFIX}/{own.id}",
        headers=headers_for("sales"),
        json={"subject": "sales edited own"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["subject"] == "sales edited own"
    assert body["owner_user_id"] == str(USERS["sales"])
    db_session.expire_all()
    assert db_session.get(Interaction, own.id).subject == "sales edited own"


def test_ac2_owner_can_delete_own_record_but_not_someone_elses(client, db_session):
    other = insert_interaction(db_session, owner=OTHER_USER)
    response = client.delete(f"{PREFIX}/{other.id}", headers=headers_for("sales"))
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "owner_only"
    db_session.expire_all()
    assert db_session.get(Interaction, other.id).deleted_at is None

    own = insert_interaction(db_session, owner=USERS["sales"])
    assert client.delete(f"{PREFIX}/{own.id}", headers=headers_for("sales")).status_code == 204
    db_session.expire_all()
    assert db_session.get(Interaction, own.id).deleted_at is not None


def test_ac2_account_manager_same_rule(client, db_session):
    other = insert_interaction(db_session, owner=OTHER_USER)
    assert (
        client.patch(
            f"{PREFIX}/{other.id}",
            headers=headers_for("account_manager"),
            json={"subject": "nope"},
        ).status_code
        == 403
    )
    own = insert_interaction(db_session, owner=USERS["account_manager"])
    assert (
        client.patch(
            f"{PREFIX}/{own.id}",
            headers=headers_for("account_manager"),
            json={"subject": "own"},
        ).status_code
        == 200
    )


def test_ops_manager_and_org_admin_may_change_any_record(client, db_session):
    target = insert_interaction(db_session, owner=OTHER_USER)
    response = client.patch(
        f"{PREFIX}/{target.id}", headers=headers_for("ops_manager"), json={"subject": "ops"}
    )
    assert response.status_code == 200
    assert response.json()["subject"] == "ops"

    target2 = insert_interaction(db_session, owner=OTHER_USER)
    response = client.patch(
        f"{PREFIX}/{target2.id}", headers=headers_for("org_admin"), json={"subject": "admin"}
    )
    assert response.status_code == 200


def test_ac3_search_text_has_in_scope_mark_and_no_out_of_scope_mark(client, db_session):
    in_scope = insert_interaction(db_session, site=SITE_A1)
    out_of_scope = insert_interaction(db_session, site=SITE_B1)
    # One marker per row, suffixed with the row id, so a leaked snippet is
    # detected by substring containment on the serialised response: the
    # in-scope marker must be there (positive control), the out-of-scope one
    # must not.
    in_marker = f"IN_SCOPE_MARK_{in_scope.id.hex[:12]}"
    out_marker = f"OUT_OF_SCOPE_MARK_{out_of_scope.id.hex[:12]}"
    in_scope.minutes = f"zebra {in_marker} member asked about desk capacity"
    out_of_scope.minutes = f"zebra {out_marker} confidential briefing in another venue"
    db_session.commit()

    # Negative control: without the scope filter the keyword does match both
    # rows, so the missing row below is a real scope decision, not an empty table.
    raw_count = db_session.scalar(
        select(func.count())
        .select_from(Interaction)
        .where(Interaction.minutes.contains("zebra"))
    )
    assert raw_count == 2

    response = client.get(
        f"{PREFIX}/search", headers=headers_for("sales"), params={"q": "zebra"}
    )
    assert response.status_code == 200
    payload = response.json()
    text = json.dumps(payload)
    assert payload["total"] == 1
    assert [item["id"] for item in payload["items"]] == [str(in_scope.id)]
    assert in_marker in payload["items"][0]["snippet"]
    assert f"IN_SCOPE_MARK_{in_scope.id.hex[:12]}" in text
    assert f"OUT_OF_SCOPE_MARK_{out_of_scope.id.hex[:12]}" not in text
    assert f"OUT_OF_SCOPE_MARK_{out_of_scope.id.hex[:12]}" not in response.text
    assert str(out_of_scope.id) not in response.text


def test_ac4_finance_is_403_on_every_interaction_endpoint(client, db_session):
    record = insert_interaction(db_session, owner=OTHER_USER)
    headers = headers_for("finance")
    calls = [
        client.get(PREFIX, headers=headers),
        client.get(f"{PREFIX}/search", headers=headers, params={"q": "matrix"}),
        client.get(
            f"{PREFIX}/timeline",
            headers=headers,
            params={"contact_id": str(CONTACT_1)},
        ),
        client.get(f"{PREFIX}/duplicates", headers=headers),
        client.get(f"{PREFIX}/stats", headers=headers),
        client.get(f"{PREFIX}/{record.id}", headers=headers),
        client.get(f"{PREFIX}/{record.id}/history", headers=headers),
        client.post(
            PREFIX,
            headers=headers,
            json={
                "contact_id": str(CONTACT_1),
                "site_id": str(SITE_A1),
                "kind": "call",
                "subject": "finance write",
            },
        ),
        client.patch(f"{PREFIX}/{record.id}", headers=headers, json={"subject": "x"}),
        client.delete(f"{PREFIX}/{record.id}", headers=headers),
        client.post(
            f"{PREFIX}/bulk",
            headers=headers,
            json={
                "items": [
                    {
                        "contact_id": str(CONTACT_1),
                        "site_id": str(SITE_A1),
                        "owner_user_id": str(OTHER_USER),
                        "kind": "call",
                        "subject": "finance bulk",
                    }
                ]
            },
        ),
        client.post(
            f"{PREFIX}/merge",
            headers=headers,
            json={"target_id": str(record.id), "source_ids": [str(uuid.uuid4())]},
        ),
    ]
    assert [response.status_code for response in calls] == [403] * 12


def test_org_admin_is_not_limited_by_site(client, db_session):
    insert_interaction(db_session, site=SITE_A1, owner=OTHER_USER)
    insert_interaction(db_session, site=SITE_B1, owner=OTHER_USER)

    # org_admin has no X-Sites or an empty one and still sees every site.
    response = client.get(PREFIX, headers=headers_for("org_admin"))
    assert response.status_code == 200
    assert response.json()["total"] == 2
    narrowed = client.get(PREFIX, headers=headers_for("org_admin", sites=""))
    assert narrowed.status_code == 200
    assert narrowed.json()["total"] == 2

    record_b = db_session.scalar(select(Interaction).where(Interaction.site_id == SITE_B1))
    assert _detail(client, record_b.id, "org_admin").status_code == 200
    assert _detail(client, record_b.id, "ops_manager").status_code == 404
    assert _detail(client, record_b.id, "sales").status_code == 404


def test_org_admin_may_be_narrowed_to_a_declared_site(client, db_session):
    insert_interaction(db_session, site=SITE_A1, owner=OTHER_USER)
    record_b = insert_interaction(db_session, site=SITE_B1, owner=OTHER_USER)

    narrow = headers_for("org_admin", sites=str(SITE_A1))
    listing = client.get(PREFIX, headers=narrow)
    assert listing.status_code == 200
    assert listing.json()["total"] == 1
    # X-Sites can only shrink the IAM grant: B1 becomes invisible, not widened.
    assert _detail(client, record_b.id, "org_admin", sites=str(SITE_A1)).status_code == 404
    assert _detail(client, record_b.id, "org_admin").status_code == 200


def test_sales_list_only_contains_permitted_sites(client, db_session):
    """IAM issues SITE_A1 + SITE_A2; SITE_B1 belongs to another organisation."""

    insert_interaction(db_session, site=SITE_A1)
    insert_interaction(db_session, site=SITE_A1)
    insert_interaction(db_session, site=SITE_A2)
    insert_interaction(db_session, site=SITE_B1)

    raw = db_session.scalar(select(func.count()).select_from(Interaction))
    assert raw == 4  # negative control: the table really holds four rows

    response = client.get(PREFIX, headers=headers_for("sales"))
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 3
    assert {item["site_id"] for item in body["items"]} == {str(SITE_A1), str(SITE_A2)}

    narrowed = client.get(PREFIX, headers=headers_for("sales", sites=str(SITE_A2)))
    assert narrowed.status_code == 200
    assert narrowed.json()["total"] == 1
    assert {item["site_id"] for item in narrowed.json()["items"]} == {str(SITE_A2)}


def test_explicit_out_of_scope_site_filter_is_403(client, db_session):
    insert_interaction(db_session, site=SITE_B1)
    response = client.get(
        PREFIX, headers=headers_for("sales"), params={"site_id": str(SITE_B1)}
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "site_out_of_scope"


def test_cross_org_and_missing_ids_are_indistinguishable(client, db_session):
    foreign = insert_interaction(db_session, org=ORG_B, site=SITE_A1)
    missing = uuid.uuid4()
    first = _detail(client, foreign.id, "sales")
    second = _detail(client, missing, "sales")
    assert first.status_code == second.status_code == 404
    body_a = first.json()["error"]
    body_b = second.json()["error"]
    for body in (body_a, body_b):
        body.pop("request_id")
    assert body_a == body_b == {
        "code": "interaction_not_found",
        "message": "interaction not found",
        "details": {},
    }


def test_soft_deleted_record_disappears_from_detail_and_list(client, db_session):
    record = insert_interaction(db_session, owner=OTHER_USER)
    assert client.delete(
        f"{PREFIX}/{record.id}", headers=headers_for("org_admin")
    ).status_code == 204
    assert _detail(client, record.id, "org_admin").status_code == 404
    assert client.get(PREFIX, headers=headers_for("org_admin")).json()["total"] == 0


def test_create_sets_owner_and_enforces_site_scope(client, db_session):
    body = {
        "contact_id": str(CONTACT_1),
        "site_id": str(SITE_A1),
        "kind": "visit",
        "subject": "member visited",
        "minutes": "member visited the space",
    }
    response = client.post(PREFIX, headers=headers_for("sales"), json=body)
    assert response.status_code == 201
    assert response.json()["owner_user_id"] == str(USERS["sales"])

    body["site_id"] = str(SITE_B1)
    response = client.post(PREFIX, headers=headers_for("sales"), json=body)
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "site_out_of_scope"

    response = client.post(PREFIX, headers=headers_for("org_admin"), json=body)
    assert response.status_code == 201
    assert response.json()["site_id"] == str(SITE_B1)


def test_viewer_is_read_only(client, db_session):
    record = insert_interaction(db_session, owner=USERS["viewer"])
    headers = headers_for("viewer")
    assert client.get(PREFIX, headers=headers).status_code == 200
    assert _detail(client, record.id, "viewer").status_code == 200
    assert (
        client.post(
            PREFIX,
            headers=headers,
            json={
                "contact_id": str(CONTACT_1),
                "site_id": str(SITE_A1),
                "kind": "call",
                "subject": "viewer write",
            },
        ).status_code
        == 403
    )
    assert (
        client.patch(
            f"{PREFIX}/{record.id}", headers=headers, json={"subject": "viewer edit"}
        ).status_code
        == 403
    )
    assert client.delete(f"{PREFIX}/{record.id}", headers=headers).status_code == 403


def test_history_is_scoped_and_records_create_and_update(client, db_session):
    create = client.post(
        PREFIX,
        headers=headers_for("sales"),
        json={
            "contact_id": str(CONTACT_1),
            "site_id": str(SITE_A1),
            "kind": "meeting",
            "subject": "history subject",
            "minutes": "history minutes",
        },
    )
    assert create.status_code == 201
    interaction_id = create.json()["id"]
    assert (
        client.patch(
            f"{PREFIX}/{interaction_id}",
            headers=headers_for("sales"),
            json={"minutes": "updated minutes"},
        ).status_code
        == 200
    )
    response = client.get(
        f"{PREFIX}/{interaction_id}/history", headers=headers_for("sales")
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["total"] == 2
    assert {item["action"] for item in payload["items"]} == {"create", "update"}
    assert any(
        "minutes" in item["changed_fields"] for item in payload["items"]
    )

    foreign = insert_interaction(db_session, site=SITE_B1)
    assert (
        client.get(
            f"{PREFIX}/{foreign.id}/history", headers=headers_for("sales")
        ).status_code
        == 404
    )


def test_duplicate_groups_exclude_out_of_scope_records(client, db_session):
    now = utcnow()
    first = insert_interaction(
        db_session, site=SITE_A1, occurred_at=now - timedelta(minutes=30)
    )
    second = insert_interaction(
        db_session, site=SITE_A1, occurred_at=now - timedelta(minutes=20)
    )
    outside = insert_interaction(
        db_session, site=SITE_B1, occurred_at=now - timedelta(minutes=25)
    )

    raw = db_session.scalar(
        select(func.count())
        .select_from(Interaction)
        .where(Interaction.contact_id == CONTACT_1, Interaction.kind == "meeting")
    )
    assert raw == 3  # negative control: all three exist

    sales = client.get(f"{PREFIX}/duplicates", headers=headers_for("sales"))
    assert sales.status_code == 200
    groups = sales.json()["groups"]
    assert len(groups) == 1
    assert groups[0]["count"] == 2
    assert str(outside.id) not in groups[0]["interaction_ids"]
    assert set(groups[0]["interaction_ids"]) == {str(first.id), str(second.id)}

    admin = client.get(f"{PREFIX}/duplicates", headers=headers_for("org_admin"))
    assert admin.json()["groups"][0]["count"] == 3

def test_stats_counts_only_records_in_scope(client, db_session):
    """A1 has two, B1 one; a sales user in A1 must see 2 and never infer B1."""

    insert_interaction(db_session, site=SITE_A1, kind="meeting")
    insert_interaction(db_session, site=SITE_A1, kind="call")
    insert_interaction(db_session, site=SITE_B1, kind="meeting")

    raw = db_session.scalar(select(func.count()).select_from(Interaction))
    assert raw == 3  # negative control: the third row really exists

    sales = client.get(f"{PREFIX}/stats", headers=headers_for("sales"))
    assert sales.status_code == 200
    assert sales.json()["total"] == 2
    assert sales.json()["by_kind"]["meeting"] == 1
    assert sales.json()["by_kind"]["call"] == 1

    admin = client.get(f"{PREFIX}/stats", headers=headers_for("org_admin"))
    assert admin.status_code == 200
    assert admin.json()["total"] == 3
    assert admin.json()["by_kind"]["meeting"] == 2
