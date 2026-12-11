"""Offline end-to-end check: the real app over an in-memory SQLite database.

No PostgreSQL, no network, no container: this check builds the same FastAPI
application ``crm.main`` exposes, points ``crm.db`` at an in-memory SQLite
database, creates the schema from the SQLAlchemy metadata and drives every
route through starlette's TestClient. It runs

* all 84 role/endpoint combinations declared in
  ``crm/permissions/matrix/interaction.yaml``, asserting the expected status,
* the acceptance scenarios: ownership (AC2), finance denial (AC4), search
  scope (AC3), bulk service-only, merge roles, org_admin site freedom, and the
  empty site set semantics (200 + 0 rows for reads, 404 for detail/history).

Usage:  python scripts/offline_e2e.py      (needs the runtime dependencies from
requirements.txt: fastapi, starlette, SQLAlchemy and pydantic - no database, no
network and no container are required)

Fixtures and identity constants come from ``tests/helpers.py`` so the offline
check and the PostgreSQL suite cannot drift apart.
"""

from __future__ import annotations

import json
import os
import sys
import uuid
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

# Configuration first: crm.config caches Settings, so the environment must be
# complete before any crm module is imported. The database URL is never used to
# open a connection - crm.db is rebound to SQLite below - but Settings refuses
# to build without one.
os.environ["INTERACTION_DATABASE_URL"] = "sqlite://"
os.environ["APP_ENV"] = "test"
os.environ["INTERACTION_IDENTITY_MODE"] = "dev"
os.environ["INTERACTION_SERVICE_TOKEN"] = "test-service-token"
os.environ["INTERACTION_GATEWAY_TOKEN"] = ""
os.environ["INTERACTION_MAX_BULK_ITEMS"] = "5"
os.environ["INTERACTION_DUPLICATE_WINDOW_MINUTES"] = "120"

from sqlalchemy import create_engine, delete, func, select, text  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from crm import db as db_module  # noqa: E402
from crm.config import ConfigError, Settings, get_settings  # noqa: E402
from crm.models import Base, Interaction, InteractionRevision  # noqa: E402
from crm.permissions.loader import load_matrix  # noqa: E402
from crm.security import identity  # noqa: E402
from tests.helpers import (  # noqa: E402
    CONTACT_1,
    ORG_A,
    ORG_B,
    OTHER_USER,
    SITE_A1,
    SITE_B1,
    TEST_IAM_GRANTS,
    USERS,
    bulk_item,
    headers_for,
    insert_interaction,
    utcnow,
)

PREFIX = "/api/v1/interactions"

CHECKS = 0
COMBOS = 0


def check(condition: bool, message: str) -> None:
    """Count one assertion; raise immediately so the first failure is visible."""

    global CHECKS
    CHECKS += 1
    if not condition:
        raise AssertionError(message)


def status(response) -> int:
    return response.status_code


def error_code(response) -> str:
    body = response.json()
    return body.get("error", {}).get("code", "")


def build_database():
    """In-memory SQLite bound to the app, with the crm_int schema attached.

    ``StaticPool`` keeps one DBAPI connection alive so the in-memory database
    survives across the threads TestClient uses, and ``ATTACH DATABASE`` creates
    the ``crm_int`` schema the models and the migration both declare.
    """

    engine = create_engine(
        "sqlite://",
        poolclass=StaticPool,
        connect_args={"check_same_thread": False},
        future=True,
    )
    with engine.begin() as connection:
        connection.execute(text("ATTACH DATABASE ':memory:' AS crm_int"))
    Base.metadata.create_all(engine)
    db_module._engine = engine
    db_module._session_factory = sessionmaker(
        bind=engine, expire_on_commit=False, future=True
    )
    return engine


def reset(session) -> None:
    session.execute(delete(InteractionRevision))
    session.execute(delete(Interaction))
    session.commit()


def fixture_for(session, name: str, role: str) -> dict:
    """Create the rows one matrix row needs; mirrors tests/test_matrix.py."""

    if name in ("bulk_service", "new_site_a1"):
        return {}
    if name == "merge_pair":
        target = insert_interaction(session, owner=OTHER_USER)
        source = insert_interaction(session, owner=OTHER_USER)
        return {"id": target.id, "source_id": source.id}
    if name == "own_record":
        record = insert_interaction(session, owner=USERS[role])
    elif name == "other_site":
        record = insert_interaction(session, site=SITE_B1, owner=OTHER_USER)
    else:
        record = insert_interaction(session, owner=OTHER_USER)
    return {"id": record.id}


def call(client, endpoint: dict, role: str, fixture: dict):
    name = endpoint["name"]
    path = endpoint["path"]
    params = None
    body = None
    if "{interaction_id}" in path:
        path = path.replace("{interaction_id}", str(fixture["id"]))
    if name == "search":
        params = {"q": "matrix"}
    elif name == "timeline":
        params = {"contact_id": str(CONTACT_1)}
    elif name == "create":
        body = {
            "contact_id": str(CONTACT_1),
            "site_id": str(SITE_A1),
            "kind": "meeting",
            "subject": "matrix create",
            "minutes": "matrix create minutes",
            "occurred_at": utcnow().isoformat(),
        }
    elif name == "update":
        body = {"subject": "matrix updated"}
    elif name == "bulk_upsert":
        body = {"items": [bulk_item()]}
    elif name == "merge":
        body = {"target_id": str(fixture["id"]), "source_ids": [str(fixture["source_id"])]}
    return client.request(
        endpoint["method"], path, headers=headers_for(role), params=params, json=body
    )


def run_matrix(client, session) -> None:
    """AC1: every role/endpoint combination in the YAML, status for status."""

    global COMBOS
    matrix = load_matrix()
    roles = list(matrix["roles"])
    endpoints = matrix["endpoints"]
    check(len(roles) == 7, f"expected 7 roles, found {len(roles)}")
    check(len(endpoints) == 12, f"expected 12 endpoints, found {len(endpoints)}")
    for endpoint in endpoints:
        for role in roles:
            reset(session)
            fixture = fixture_for(session, endpoint["fixture"], role)
            response = call(client, endpoint, role, fixture)
            expected = endpoint["expected"][role]
            COMBOS += 1
            check(
                status(response) == expected,
                f"{endpoint['name']} as {role}: expected {expected}, "
                f"got {status(response)} {response.text}",
            )
            if expected >= 400:
                body = response.json()
                check(bool(body["error"]["code"]), f"{endpoint['name']}/{role}: no error code")
                check(bool(body["error"]["request_id"]), f"{endpoint['name']}/{role}: no request id")
    check(COMBOS == 84, f"expected 84 combinations, ran {COMBOS}")


def run_scenarios(client, session) -> None:
    """The ownership / role cases the matrix declares as scenarios."""

    matrix = load_matrix()
    by_name = {endpoint["name"]: endpoint for endpoint in matrix["endpoints"]}
    for scenario in matrix["scenarios"]:
        reset(session)
        endpoint = by_name[scenario["endpoint"]]
        fixture = fixture_for(session, scenario["fixture"], scenario["role"])
        response = call(client, endpoint, scenario["role"], fixture)
        check(
            status(response) == scenario["expected_status"],
            f"{scenario['name']}: expected {scenario['expected_status']}, "
            f"got {status(response)} {response.text}",
        )
        expected_error = scenario.get("expected_error")
        if expected_error:
            check(
                error_code(response) == expected_error,
                f"{scenario['name']}: expected error {expected_error}, got {error_code(response)}",
            )


def run_ownership(client, session) -> None:
    """AC2: the owner rule, over HTTP, both directions."""

    reset(session)
    mine = insert_interaction(session, owner=USERS["sales"])
    theirs = insert_interaction(session, owner=OTHER_USER)

    own = client.patch(
        f"{PREFIX}/{mine.id}", headers=headers_for("sales"), json={"subject": "mine"}
    )
    check(status(own) == 200, f"sales editing own record: {status(own)} {own.text}")
    check(own.json()["subject"] == "mine", "own record was not updated")

    other = client.patch(
        f"{PREFIX}/{theirs.id}", headers=headers_for("sales"), json={"subject": "theirs"}
    )
    check(status(other) == 403, f"sales editing another owner: {status(other)} {other.text}")
    check(error_code(other) == "owner_only", f"expected owner_only, got {error_code(other)}")

    # The manager roles bypass the owner rule; the record stays visible in scope.
    managed = client.patch(
        f"{PREFIX}/{theirs.id}", headers=headers_for("ops_manager"), json={"subject": "managed"}
    )
    check(status(managed) == 200, f"ops_manager editing another owner: {status(managed)}")

    # Deleting follows the same rule: own 204, someone else 403 owner_only.
    doomed = insert_interaction(session, owner=USERS["account_manager"])
    own_delete = client.delete(f"{PREFIX}/{doomed.id}", headers=headers_for("account_manager"))
    check(status(own_delete) == 204, f"account_manager deleting own record: {status(own_delete)}")
    blocked = client.delete(f"{PREFIX}/{theirs.id}", headers=headers_for("sales"))
    check(status(blocked) == 403, f"sales deleting another owner: {status(blocked)}")
    check(error_code(blocked) == "owner_only", "delete denial must be owner_only")


def run_finance_denial(client, session) -> None:
    """AC4: finance holds no interaction permission at all - 403 everywhere."""

    reset(session)
    record = insert_interaction(session, owner=OTHER_USER)
    matrix = load_matrix()
    headers = headers_for("finance")
    for endpoint in matrix["endpoints"]:
        path = endpoint["path"].replace("{interaction_id}", str(record.id))
        params = None
        body = None
        if endpoint["name"] == "search":
            params = {"q": "matrix"}
        elif endpoint["name"] == "timeline":
            params = {"contact_id": str(CONTACT_1)}
        elif endpoint["name"] == "create":
            body = {"contact_id": str(CONTACT_1), "site_id": str(SITE_A1), "kind": "meeting", "subject": "x"}
        elif endpoint["name"] == "update":
            body = {"subject": "x"}
        elif endpoint["name"] == "bulk_upsert":
            body = {"items": [bulk_item()]}
        elif endpoint["name"] == "merge":
            body = {"target_id": str(record.id), "source_ids": [str(uuid.uuid4())]}
        response = client.request(endpoint["method"], path, headers=headers, params=params, json=body)
        # Bulk is guarded by the service check before the permission check, so
        # finance is denied there with service_only; every other route denies on
        # the missing crm.interaction.* permission.
        expected_code = "service_only" if endpoint["name"] == "bulk_upsert" else "permission_denied"
        check(
            status(response) == 403,
            f"finance {endpoint['name']}: expected 403, got {status(response)} {response.text}",
        )
        check(
            error_code(response) == expected_code,
            f"finance {endpoint['name']}: expected {expected_code}, got {error_code(response)}",
        )


def run_search_scope(client, session) -> None:
    """AC3: search never leaks a record - or its snippet - from outside scope."""

    reset(session)
    inside = insert_interaction(session, owner=OTHER_USER, site=SITE_A1)
    outside_site = insert_interaction(session, owner=OTHER_USER, site=SITE_B1)
    outside_org = insert_interaction(session, owner=OTHER_USER, org=ORG_B, site=SITE_B1)
    # One marker per row, derived from the row id: the in-scope marker proves the
    # response body really carries snippet text (positive control), and the two
    # outside markers are the exact strings that must never appear in it.
    in_marker = f"IN_SCOPE_SNIPPET_{inside.id.hex[:12]}"
    outside_site_marker = f"OUT_OF_SCOPE_SNIPPET_{outside_site.id.hex[:12]}"
    outside_org_marker = f"OUT_OF_SCOPE_SNIPPET_{outside_org.id.hex[:12]}"
    inside.minutes = f"needle {in_marker} member asked about desk capacity"
    outside_site.minutes = f"needle {outside_site_marker} confidential briefing"
    outside_org.minutes = f"needle {outside_org_marker} confidential briefing"
    session.commit()

    response = client.get(f"{PREFIX}/search", headers=headers_for("sales"), params={"q": "needle"})
    check(status(response) == 200, f"search as sales: {status(response)} {response.text}")
    body = response.json()
    payload = json.dumps(body)
    ids = {item["id"] for item in body["items"]}
    check(str(inside.id) in ids, "in-scope record missing from search")
    check(str(outside_site.id) not in ids, "search leaked a record from another site")
    check(str(outside_org.id) not in ids, "search leaked a record from another organisation")
    check(body["total"] == 1, f"expected exactly 1 hit, got {body['total']}")
    # The assertion is on the serialised response, not on a count: a leaked
    # snippet fails here even when the item list itself is already filtered.
    check(in_marker in payload, "in-scope snippet marker missing from the response")
    check(outside_site_marker not in payload, "snippet leaked text from another site")
    check(outside_org_marker not in payload, "snippet leaked text from another organisation")
    for marker, label in ((outside_site_marker, "site"), (outside_org_marker, "org")):
        check(marker not in response.text, f"raw response leaked an out-of-scope {label} marker")

    # Counter-evidence: the rows really exist, so the filtering is a scope
    # decision and not an empty table. This count bypasses apply_interaction_scope.
    with session.get_bind().connect() as connection:
        rows = connection.execute(
            text("SELECT count(*) FROM crm_int.interaction WHERE minutes LIKE 'needle%'")
        ).scalar_one()
    check(rows == 3, f"raw SQL should see 3 needle rows, saw {rows}")

    # The same query as a caller whose grant covers neither site returns nothing.
    narrowed = client.get(
        f"{PREFIX}/search",
        headers=headers_for("sales", sites=""),
        params={"q": "needle"},
    )
    check(status(narrowed) == 200, f"empty-site search: {status(narrowed)}")
    check(narrowed.json()["items"] == [], "empty site set must return no hits")


def run_bulk(client, session) -> None:
    """Bulk writes accept the service credential only."""

    reset(session)
    body = {"items": [bulk_item(), bulk_item(site=SITE_A1)]}

    as_user = client.post(f"{PREFIX}/bulk", headers=headers_for("org_admin"), json=body)
    check(status(as_user) == 403, f"bulk with a user token: {status(as_user)}")
    check(error_code(as_user) == "service_only", f"expected service_only, got {error_code(as_user)}")

    as_service = client.post(f"{PREFIX}/bulk", headers=headers_for("service"), json=body)
    check(status(as_service) == 201, f"bulk with the service token: {status(as_service)} {as_service.text}")
    check(as_service.json()["created"] == 2, "bulk did not create both items")
    stored = session.scalar(select(func.count()).select_from(Interaction))
    check(stored == 2, f"expected 2 stored rows, found {stored}")

    # The limit is enforced on the service path too (INTERACTION_MAX_BULK_ITEMS=5).
    too_many = {"items": [bulk_item() for _ in range(6)]}
    over = client.post(f"{PREFIX}/bulk", headers=headers_for("service"), json=too_many)
    check(status(over) == 422, f"over-limit bulk: {status(over)}")
    check(error_code(over) == "bulk_limit_exceeded", f"expected bulk_limit_exceeded, got {error_code(over)}")


def run_service_read_switch(client, session) -> None:
    """Service reads are closed by default and org-bound when opened.

    The permission matrix grants service bulk_write only, so the read routes
    answer 403 permission_denied. INTERACTION_SERVICE_READ_ENABLED is the one
    deployment override: it adds crm.interaction.read, and the organisation
    predicate still decides what is visible. Writes stay closed because they
    require crm.interaction.write, which service never holds.
    """

    reset(session)
    mine = insert_interaction(session, owner=OTHER_USER, site=SITE_A1)
    foreign = insert_interaction(session, owner=OTHER_USER, org=ORG_B, site=SITE_B1)

    closed = client.get(PREFIX, headers=headers_for("service"))
    check(status(closed) == 403, f"service read with the switch off: {status(closed)} {closed.text}")
    check(
        error_code(closed) == "permission_denied",
        f"service read must be permission_denied, got {error_code(closed)}",
    )

    os.environ["INTERACTION_SERVICE_READ_ENABLED"] = "true"
    get_settings.cache_clear()
    try:
        opened = client.get(PREFIX, headers=headers_for("service"))
        check(status(opened) == 200, f"service read with the switch on: {status(opened)} {opened.text}")
        check(
            {item["id"] for item in opened.json()["items"]} == {str(mine.id)},
            "service read must stay inside its own organisation",
        )
        cross = client.get(f"{PREFIX}/{foreign.id}", headers=headers_for("service"))
        check(status(cross) == 404, f"service cross-org detail: {status(cross)}")
        check(
            error_code(cross) == "interaction_not_found",
            f"service cross-org detail must be interaction_not_found, got {error_code(cross)}",
        )
        blocked = client.patch(
            f"{PREFIX}/{mine.id}",
            headers=headers_for("service"),
            json={"subject": "opened by service"},
        )
        check(status(blocked) == 403, f"service read must not become write: {status(blocked)}")
        check(
            error_code(blocked) == "permission_denied",
            f"service write must stay permission_denied, got {error_code(blocked)}",
        )
    finally:
        os.environ.pop("INTERACTION_SERVICE_READ_ENABLED", None)
        get_settings.cache_clear()

    # An explicitly blank switch is a startup error, not another spelling of
    # "use the default": failing open on INTERACTION_SERVICE_READ_ENABLED= is
    # exactly the bug this check exists to prevent from coming back.
    os.environ["INTERACTION_SERVICE_READ_ENABLED"] = ""
    try:
        get_settings.cache_clear()
        try:
            Settings.from_env()
        except ConfigError as exc:
            check(
                "INTERACTION_SERVICE_READ_ENABLED" in str(exc),
                f"blank switch error must name the variable: {exc}",
            )
        else:
            check(False, "an explicitly blank INTERACTION_SERVICE_READ_ENABLED was accepted")
    finally:
        os.environ.pop("INTERACTION_SERVICE_READ_ENABLED", None)
        get_settings.cache_clear()

def run_merge(client, session) -> None:
    """Merge is org_admin and ops_manager only; everyone else is 403."""

    for role, expected in (
        ("org_admin", 200),
        ("ops_manager", 200),
        ("account_manager", 403),
        ("sales", 403),
        ("viewer", 403),
        ("finance", 403),
        ("service", 403),
    ):
        reset(session)
        target = insert_interaction(session, owner=OTHER_USER)
        source = insert_interaction(session, owner=OTHER_USER)
        payload = {"target_id": str(target.id), "source_ids": [str(source.id)]}
        response = client.post(f"{PREFIX}/merge", headers=headers_for(role), json=payload)
        check(
            status(response) == expected,
            f"merge as {role}: expected {expected}, got {status(response)} {response.text}",
        )
        if expected == 200:
            check(response.json()["merged"] == 1, f"merge as {role} did not merge one source")
            # The request committed in another session; drop the stale copy first.
            session.expire_all()
            merged = session.get(Interaction, source.id)
            check(merged.deleted_at is not None, f"merge as {role} left the source live")


def run_site_scope(client, session) -> None:
    """Site scoping: org_admin is free, everyone else is bounded, empty is empty."""

    reset(session)
    a1 = insert_interaction(session, owner=OTHER_USER, site=SITE_A1)
    b1 = insert_interaction(session, owner=OTHER_USER, site=SITE_B1)

    # org_admin sees every site of the organisation, with or without X-Sites.
    for sites in (None, ""):
        headers = headers_for("org_admin") if sites is None else headers_for("org_admin", sites="")
        response = client.get(PREFIX, headers=headers)
        check(status(response) == 200, f"org_admin list (sites={sites!r}): {status(response)}")
        check(response.json()["total"] == 2, f"org_admin must see both sites, saw {response.json()['total']}")

    # A site-bound role sees only its own site, and cannot reach the other one.
    listed = client.get(PREFIX, headers=headers_for("sales"))
    check(status(listed) == 200, f"sales list: {status(listed)}")
    check({item["site_id"] for item in listed.json()["items"]} == {str(SITE_A1)}, "sales saw a foreign site")
    detail = client.get(f"{PREFIX}/{b1.id}", headers=headers_for("sales"))
    check(status(detail) == 404, f"sales detail on a foreign site: {status(detail)}")
    check(error_code(detail) == "interaction_not_found", "cross-site detail must be interaction_not_found")

    # An explicit site filter outside the scope is a 403, not a silent empty page.
    filtered = client.get(
        PREFIX, headers=headers_for("sales"), params={"site_id": str(SITE_B1)}
    )
    check(status(filtered) == 403, f"explicit out-of-scope site filter: {status(filtered)}")
    check(error_code(filtered) == "site_out_of_scope", f"expected site_out_of_scope, got {error_code(filtered)}")

    # A write aimed at a foreign site is the same 403.
    write = client.post(
        PREFIX,
        headers=headers_for("sales"),
        json={
            "contact_id": str(CONTACT_1),
            "site_id": str(SITE_B1),
            "kind": "meeting",
            "subject": "cross site write",
        },
    )
    check(status(write) == 403, f"cross-site create: {status(write)}")
    check(error_code(write) == "site_out_of_scope", "cross-site create must be site_out_of_scope")

    # A gateway declaration of a site IAM never issued is a claim of authority.
    forged = client.get(PREFIX, headers=headers_for("sales", sites=str(SITE_B1)))
    check(status(forged) == 403, f"forged X-Sites: {status(forged)}")
    check(error_code(forged) == "site_out_of_scope", "forged X-Sites must be site_out_of_scope")


def run_empty_site_set(client, session) -> None:
    """No site access is an empty result set, not a permission error.

    This is the semantics the empty X-Sites declaration produces: the scope is
    narrowed to nothing, so reads answer 200 with zero rows and record lookups
    answer 404. Only a missing permission or an explicit out-of-scope target is
    a 403.
    """

    reset(session)
    record = insert_interaction(session, owner=USERS["sales"], site=SITE_A1)
    headers = headers_for("sales", sites="")

    listed = client.get(PREFIX, headers=headers)
    check(status(listed) == 200, f"empty-site list: {status(listed)} {listed.text}")
    check(listed.json()["total"] == 0, "empty-site list must report total 0")
    check(listed.json()["items"] == [], "empty-site list must return no items")

    searched = client.get(f"{PREFIX}/search", headers=headers, params={"q": "fixture"})
    check(status(searched) == 200, f"empty-site search: {status(searched)}")
    check(searched.json()["items"] == [], "empty-site search must return no items")

    timed = client.get(f"{PREFIX}/timeline", headers=headers, params={"contact_id": str(CONTACT_1)})
    check(status(timed) == 200, f"empty-site timeline: {status(timed)}")
    check(timed.json()["total"] == 0, "empty-site timeline must report total 0")

    dupes = client.get(f"{PREFIX}/duplicates", headers=headers)
    check(status(dupes) == 200, f"empty-site duplicates: {status(dupes)}")
    check(dupes.json()["groups"] == [], "empty-site duplicates must return no groups")

    detail = client.get(f"{PREFIX}/{record.id}", headers=headers)
    check(status(detail) == 404, f"empty-site detail: {status(detail)}")
    check(error_code(detail) == "interaction_not_found", "empty-site detail must be interaction_not_found")

    history = client.get(f"{PREFIX}/{record.id}/history", headers=headers)
    check(status(history) == 404, f"empty-site history: {status(history)}")
    check(error_code(history) == "interaction_not_found", "empty-site history must be interaction_not_found")

    # The row is still there for a caller with a grant: this is scope, not loss.
    visible = client.get(f"{PREFIX}/{record.id}", headers=headers_for("sales"))
    check(status(visible) == 200, f"full-grant detail after the empty run: {status(visible)}")


def main() -> int:
    engine = build_database()
    identity.iam_site_grants = lambda: TEST_IAM_GRANTS

    from fastapi.testclient import TestClient

    from crm.main import app

    session = db_module.get_session_factory()()
    try:
        with TestClient(app) as client:
            health = client.get("/healthz")
            check(status(health) == 200, f"healthz: {status(health)} {health.text}")
            check(health.json()["database"] == "ok", "healthz did not report the database as ok")
            meta = client.get("/api/v1/meta")
            check(status(meta) == 200, f"meta: {status(meta)}")
            check(
                "crm.interaction.merge" in meta.json()["permissions"],
                "meta does not advertise the merge permission",
            )

            for label, runner in (
                ("AC1 matrix: 7 roles x 12 endpoints", run_matrix),
                ("AC1 matrix: declared scenarios", run_scenarios),
                ("AC2 ownership rule", run_ownership),
                ("AC4 finance denied on every endpoint", run_finance_denial),
                ("AC3 search scope and snippets", run_search_scope),
                ("bulk writes are service only", run_bulk),
                ("service read switch: off 403, on org-bound 200", run_service_read_switch),
                ("merge is org_admin / ops_manager only", run_merge),
                ("site scope and X-Sites upper bound", run_site_scope),
                ("empty site set: reads 200+0, detail 404", run_empty_site_set),
            ):
                before = CHECKS
                runner(client, session)
                print(f"[ok] {label} ({CHECKS - before} checks)")
    finally:
        session.close()
        engine.dispose()

    print(f"OFFLINE E2E OK ({CHECKS} checks, {COMBOS} role-endpoint combos)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
