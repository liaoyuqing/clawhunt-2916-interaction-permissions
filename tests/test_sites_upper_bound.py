"""X-Sites is an upper bound on the IAM grant, never a source of scope.

Every case starts from an IAM stub that issues ORG_A / SITE_A1 + SITE_A2 to the
role, then sends a gateway declaration. A declaration can only shrink the
result. Naming a site IAM never issued - another organisation's site, a
malformed identifier, a wildcard - is a claim of authority the caller does not
hold, so it is rejected with 403 site_out_of_scope before the request reaches
the database. An empty declaration is not such a claim: it is a bounded
narrowing to "no sites", so the scope becomes empty and the ordinary scope
rules answer instead - reads give 200 with zero rows, detail and history give
404 interaction_not_found.
"""

from __future__ import annotations

import uuid

import pytest

from crm.security.identity import Principal, SiteGrant, resolve_site_scope
from tests.helpers import (
    CONTACT_1,
    ORG_A,
    ORG_B,
    SITE_A1,
    SITE_A2,
    SITE_B1,
    USERS,
    insert_interaction,
)

PREFIX = "/api/v1/interactions"


def _headers(role: str, sites: str, user=None) -> dict[str, str]:
    return {
        "X-User-Id": str(user or USERS[role]),
        "X-Org-Id": str(ORG_A),
        "X-Roles": role,
        "X-Sites": sites,
    }


def test_iam_grant_is_the_source_of_scope_without_any_header():
    """The grant alone produces the site list; no request header is consulted."""

    grant = SiteGrant(ORG_A, frozenset({SITE_A1}))
    site_ids, all_sites = resolve_site_scope(
        org_id=ORG_A, roles=frozenset({"sales"}), grant=grant
    )
    assert site_ids == frozenset({SITE_A1})
    assert all_sites is False


def test_grant_for_a_foreign_org_is_discarded():
    grant = SiteGrant(ORG_B, frozenset({SITE_B1}))
    site_ids, all_sites = resolve_site_scope(
        org_id=ORG_A, roles=frozenset({"sales"}), grant=grant
    )
    assert site_ids == frozenset()
    assert all_sites is False


@pytest.mark.parametrize(
    "declared,expected",
    [
        (str(SITE_A1), {str(SITE_A1)}),
        (f"{SITE_A1},{SITE_A2}", {str(SITE_A1), str(SITE_A2)}),
        (f" {SITE_A1} , {SITE_A2} ", {str(SITE_A1), str(SITE_A2)}),
    ],
)
def test_declaration_may_shrink_the_grant(client, db_session, declared, expected):
    insert_interaction(db_session, site=SITE_A1)
    insert_interaction(db_session, site=SITE_A2)
    response = client.get(PREFIX, headers=_headers("sales", declared))
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == len(expected)
    assert {item["site_id"] for item in body["items"]} == expected


@pytest.mark.parametrize(
    "declared",
    [
        str(SITE_B1),                      # site of another organisation
        f"{SITE_A1},{SITE_B1}",            # one valid site smuggled with a foreign one
        "*",                               # wildcard is not a site identifier
        "all",                             # plain text
        "site-a1",                         # non UUID token
        f"{uuid.uuid4()}",                 # random site IAM never issued
        "00000000-0000-4000-8000-000000000000",  # syntactically valid, not issued
    ],
)
def test_declaration_outside_the_grant_is_403(client, db_session, declared):
    insert_interaction(db_session, site=SITE_A1)
    response = client.get(PREFIX, headers=_headers("sales", declared))
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "site_out_of_scope"
    assert response.json()["error"]["details"]["header"] == "X-Sites"


@pytest.mark.parametrize("declared", ["", " , ", ",,,"])
def test_empty_declaration_reads_as_an_empty_page_not_a_403(client, db_session, declared):
    """No site access is an empty result set, not a permission error."""

    insert_interaction(db_session, site=SITE_A1)
    insert_interaction(db_session, site=SITE_A2)
    response = client.get(PREFIX, headers=_headers("sales", declared))
    assert response.status_code == 200
    body = response.json()
    assert body["total"] == 0
    assert body["items"] == []


@pytest.mark.parametrize("declared", ["", " , "])
def test_empty_declaration_empties_every_read_surface(client, db_session, declared):
    insert_interaction(db_session, site=SITE_A1)
    headers = _headers("sales", declared)
    for path in (
        PREFIX,
        f"{PREFIX}/search?q=call",
        f"{PREFIX}/timeline?contact_id={CONTACT_1}",
        f"{PREFIX}/duplicates",
    ):
        response = client.get(path, headers=headers)
        assert response.status_code == 200, path
        body = response.json()
        assert body.get("total", 0) == 0, path
        assert body.get("items", body.get("groups", [])) == [], path


def test_empty_declaration_makes_detail_and_history_404_not_403(client, db_session):
    record = insert_interaction(db_session, site=SITE_A1)
    headers = _headers("sales", "")
    for path in (f"{PREFIX}/{record.id}", f"{PREFIX}/{record.id}/history"):
        response = client.get(path, headers=headers)
        assert response.status_code == 404, path
        assert response.json()["error"]["code"] == "interaction_not_found", path


def test_over_long_declaration_is_rejected_beyond_the_grant(client, db_session):
    insert_interaction(db_session, site=SITE_A1)
    many = ",".join(str(uuid.uuid4()) for _ in range(200))
    response = client.get(PREFIX, headers=_headers("sales", many))
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "site_out_of_scope"


def test_declaration_does_not_widen_a_foreign_org_caller(client, db_session):
    """A caller from ORG_B declaring an ORG_A site is rejected, not upgraded."""

    headers = {
        "X-User-Id": str(USERS["sales"]),
        "X-Org-Id": str(ORG_B),
        "X-Roles": "sales",
        "X-Sites": str(SITE_A1),
    }
    response = client.get(PREFIX, headers=headers)
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "site_out_of_scope"


def test_declaration_is_ignored_for_service_identities(client, db_session):
    """A service token cannot borrow site scope; bulk stays org-wide."""

    insert_interaction(db_session, site=SITE_A1)
    headers = {
        "X-Service-Id": str(USERS["service"]),
        "X-Service-Token": "test-service-token",
        "X-Org-Id": str(ORG_A),
        "X-Sites": str(SITE_A1),
    }
    read = client.get(PREFIX, headers=headers)
    assert read.status_code == 403
    assert read.json()["error"]["code"] == "permission_denied"


def test_declared_site_list_is_snapshotted_into_the_principal():
    """Narrowing returns a new principal and never mutates the caller's grant."""

    from crm.api.deps import _narrowed_site_scope

    principal = Principal(
        user_id=USERS["sales"],
        org_id=ORG_A,
        roles=frozenset({"sales"}),
        site_ids=frozenset({SITE_A1, SITE_A2}),
        all_sites=False,
        permissions=frozenset(),
        granted_sites=frozenset({SITE_A1, SITE_A2}),
    )
    narrowed = _narrowed_site_scope(principal, frozenset({SITE_A2}))
    assert narrowed.site_ids == frozenset({SITE_A2})
    assert narrowed.granted_sites == frozenset({SITE_A1, SITE_A2})
    assert principal.site_ids == frozenset({SITE_A1, SITE_A2})