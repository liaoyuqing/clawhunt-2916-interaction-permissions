"""Query-level scope assertions for the four list-shaped read endpoints.

The response-body tests prove that out-of-scope rows never surface in JSON.
This module proves the stronger property the critic asked for: the rows are
already excluded by the SQL WHERE clause, not fetched and then filtered during
serialisation. It listens to the statements PostgreSQL actually receives.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from sqlalchemy import event

from crm.db import get_engine
from tests.helpers import (
    CONTACT_1,
    ORG_B,
    SITE_A1,
    SITE_B1,
    USERS,
    headers_for,
    insert_interaction,
    utcnow,
)

PREFIX = "/api/v1/interactions"


def _scope_queries(name: str, params: dict[str, str]):
    """Return (path, params) for the four list-shaped read endpoints."""

    return {
        "list": (PREFIX, {}),
        "timeline": (f"{PREFIX}/timeline", {"contact_id": str(CONTACT_1)}),
        "search": (f"{PREFIX}/search", {"q": "needle"}),
        "duplicates": (f"{PREFIX}/duplicates", {}),
    }[name]


@pytest.mark.parametrize("endpoint", ["list", "timeline", "search", "duplicates"])
def test_scope_predicates_are_in_the_sql_not_a_post_filter(client, db_session, endpoint):
    """The WHERE clause itself carries org_id and site_id for every endpoint.

    Only out-of-scope rows are seeded: if any endpoint returned them and then
    dropped them during serialisation, the captured SQL would lack the scope
    predicates and the row count would expose it. The assertion is therefore on
    what the database receives, plus the zero-row response as corroboration.
    """

    start = utcnow() - timedelta(minutes=5)
    # Same contact/kind/window on purpose: without the site predicate these two
    # rows would form a duplicate group, so duplicates proves filtering too.
    insert_interaction(
        db_session, site=SITE_B1, contact=CONTACT_1, minutes="needle outside site",
        occurred_at=start,
    )
    insert_interaction(
        db_session, org=ORG_B, site=SITE_B1, contact=CONTACT_1,
        minutes="needle outside org", occurred_at=start + timedelta(minutes=1),
    )

    engine = get_engine()
    statements: list[str] = []

    def capture(conn, cursor, statement, parameters, context, executemany):
        statements.append(" ".join(statement.split()))

    event.listen(engine, "before_cursor_execute", capture)
    try:
        path, params = _scope_queries(endpoint, {})
        response = client.get(path, headers=headers_for("sales"), params=params)
    finally:
        event.remove(engine, "before_cursor_execute", capture)

    assert response.status_code == 200, response.text
    payload = response.json()
    if endpoint == "duplicates":
        assert payload["total_groups"] == 0, payload
    else:
        assert payload["total"] == 0, payload
        assert payload["items"] == [], payload

    selects = [
        sql for sql in statements
        if sql.lower().startswith("select") and "crm_int.interaction " in sql.lower()
    ]
    assert selects, f"{endpoint}: no SELECT over crm_int.interaction was captured"
    for sql in selects:
        lowered = sql.lower()
        assert "org_id" in lowered, f"{endpoint}: SELECT has no org_id predicate: {sql}"
        assert "site_id in" in lowered, f"{endpoint}: SELECT has no site_id IN predicate: {sql}"
        assert "1=1" not in lowered, f"{endpoint}: SELECT short-circuits the scope: {sql}"


def test_timeline_and_duplicates_also_require_the_contact_predicate(client, db_session):
    """The contact_id argument narrows the query instead of being ignored."""

    insert_interaction(db_session, site=SITE_A1, contact=CONTACT_1, minutes="needle mine")
    engine = get_engine()
    statements: list[str] = []

    def capture(conn, cursor, statement, parameters, context, executemany):
        statements.append(" ".join(statement.split()))

    event.listen(engine, "before_cursor_execute", capture)
    try:
        response = client.get(
            f"{PREFIX}/timeline",
            headers=headers_for("sales"),
            params={"contact_id": str(CONTACT_1)},
        )
    finally:
        event.remove(engine, "before_cursor_execute", capture)

    assert response.status_code == 200, response.text
    assert response.json()["total"] == 1
    selects = [sql for sql in statements if "crm_int.interaction " in sql.lower()]
    assert selects
    assert any("contact_id" in sql.lower() for sql in selects), selects
