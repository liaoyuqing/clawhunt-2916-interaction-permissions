"""AC1: run every combination declared in crm/permissions/matrix/interaction.yaml.

The YAML file lists an expected status for all seven roles on all twelve
endpoints (84 combinations), plus scenario cases where ownership or site scope
changes the outcome. The runtime role mapping is compared with the YAML so a
permission change cannot land without a matching test expectation.
"""

from __future__ import annotations

import pytest

from crm.permissions.loader import load_matrix
from crm.security.permissions import ALL_PERMISSIONS, ROLE_PERMISSIONS
from tests.helpers import (
    CONTACT_1,
    OTHER_USER,
    SITE_A1,
    SITE_B1,
    USERS,
    bulk_item,
    headers_for,
    insert_interaction,
    utcnow,
)

MATRIX = load_matrix()
ROLES = list(MATRIX["roles"])
ENDPOINTS = MATRIX["endpoints"]
ENDPOINT_BY_NAME = {endpoint["name"]: endpoint for endpoint in ENDPOINTS}
SCENARIOS = MATRIX.get("scenarios", [])

PREFIX = MATRIX["api_prefix"]


def fixture_for(session, name: str, role: str) -> dict:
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
        body = {
            "target_id": str(fixture["id"]),
            "source_ids": [str(fixture["source_id"])],
        }
    return client.request(
        endpoint["method"], path, headers=headers_for(role), params=params, json=body
    )


def test_matrix_has_every_role_endpoint_combination() -> None:
    assert len(ENDPOINTS) == 12, [endpoint["name"] for endpoint in ENDPOINTS]
    assert len(ROLES) == 7
    assert len({endpoint["name"] for endpoint in ENDPOINTS}) == 12
    combinations = 0
    for endpoint in ENDPOINTS:
        assert set(endpoint["expected"]) == set(ROLES), endpoint["name"]
        combinations += len(endpoint["expected"])
    assert combinations == 84
    assert len(SCENARIOS) >= 13


def test_runtime_role_mapping_matches_matrix() -> None:
    assert set(MATRIX["roles"]) == set(ROLE_PERMISSIONS)
    for role, meta in MATRIX["roles"].items():
        declared = {value for value in meta["permissions"]}
        runtime = {permission.value for permission in ROLE_PERMISSIONS[role]}
        assert declared == runtime, role
        assert declared <= {permission.value for permission in ALL_PERMISSIONS}


@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("endpoint", ENDPOINTS, ids=[item["name"] for item in ENDPOINTS])
def test_matrix_combination(client, db_session, endpoint: dict, role: str) -> None:
    fixture = fixture_for(db_session, endpoint["fixture"], role)
    response = call(client, endpoint, role, fixture)
    expected = endpoint["expected"][role]
    assert response.status_code == expected, (
        f"{endpoint['name']} as {role}: expected {expected}, "
        f"got {response.status_code} {response.text}"
    )
    if expected >= 400:
        body = response.json()
        assert body["error"]["code"], body
        assert body["error"]["request_id"]


@pytest.mark.parametrize("scenario", SCENARIOS, ids=[item["name"] for item in SCENARIOS])
def test_matrix_scenario(client, db_session, scenario: dict) -> None:
    endpoint = ENDPOINT_BY_NAME[scenario["endpoint"]]
    fixture = fixture_for(db_session, scenario["fixture"], scenario["role"])
    response = call(client, endpoint, scenario["role"], fixture)
    assert response.status_code == scenario["expected_status"], (
        f"{scenario['name']}: expected {scenario['expected_status']}, "
        f"got {response.status_code} {response.text}"
    )
    expected_error = scenario.get("expected_error")
    if expected_error:
        assert response.json()["error"]["code"] == expected_error


def test_endpoint_surface_matches_matrix(client) -> None:
    schema = client.get("/openapi.json").json()
    operations = {
        (method.upper(), path)
        for path, item in schema["paths"].items()
        if path.startswith(PREFIX)
        for method in item
    }
    expected = {(endpoint["method"], endpoint["path"]) for endpoint in ENDPOINTS}
    assert operations == expected, sorted(operations ^ expected)
    # The method/path pair alone does not prove both verbs exist on the collection.
    assert ("POST", PREFIX) in operations
    assert ("GET", PREFIX) in operations
    assert len(operations) == 12
