"""Identity stub, error envelope and scope helper tests."""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.dialects import postgresql

from crm.api.deps import _verify_gateway_token
from crm.config import ConfigError, Settings
from crm.errors import Unauthenticated
from crm.main import create_app
from crm.models import Interaction
from crm.security.identity import parse_user_principal
from crm.security.scopes import apply_interaction_scope
from tests.helpers import CONTACT_1, ORG_A, SITE_A1, SITE_A2, SITE_B1, USERS, headers_for

PREFIX = "/api/v1/interactions"


def test_missing_identity_is_401(client):
    response = client.get(PREFIX)
    assert response.status_code == 401
    error = response.json()["error"]
    assert error["code"] == "unauthenticated"
    assert "X-User-Id" in error["message"]
    assert response.headers["X-Request-Id"]


def test_malformed_identity_uuid_is_401(client):
    headers = headers_for("sales")
    headers["X-User-Id"] = "not-a-uuid"
    assert client.get(PREFIX, headers=headers).status_code == 401
    headers = headers_for("sales")
    headers["X-Sites"] = "site-a1"
    assert client.get(PREFIX, headers=headers).status_code == 401


def test_missing_sites_header_is_401(client):
    headers = headers_for("sales")
    headers.pop("X-Sites")
    assert client.get(PREFIX, headers=headers).status_code == 401


def test_unknown_role_has_no_permissions(client):
    response = client.get(
        PREFIX,
        headers={
            "X-User-Id": str(USERS["sales"]),
            "X-Org-Id": str(ORG_A),
            "X-Roles": "intruder",
            "X-Sites": str(SITE_A1),
        },
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "permission_denied"


def test_both_user_and_service_headers_are_rejected(client):
    headers = headers_for("service")
    headers["X-User-Id"] = str(USERS["org_admin"])
    response = client.post(
        f"{PREFIX}/bulk", headers=headers, json={"items": []}
    )
    assert response.status_code == 401
    assert "ambiguous" in response.json()["error"]["message"]


def test_service_identity_cannot_read(client):
    for path in (PREFIX, f"{PREFIX}/search?q=matrix", f"{PREFIX}/duplicates"):
        response = client.get(path, headers=headers_for("service"))
        assert response.status_code == 403
        assert response.json()["error"]["code"] == "permission_denied"


def test_gateway_mode_fails_closed_without_server_token():
    settings = Settings(
        database_url="postgresql+psycopg://unused",
        identity_mode="gateway",
        gateway_token="",
    )
    with pytest.raises(Unauthenticated):
        _verify_gateway_token("anything", settings)
    with pytest.raises(Unauthenticated):
        _verify_gateway_token(None, settings)
    settings = Settings(
        database_url="postgresql+psycopg://unused",
        identity_mode="gateway",
        gateway_token="gateway-secret",
    )
    _verify_gateway_token("gateway-secret", settings)  # does not raise
    with pytest.raises(Unauthenticated):
        _verify_gateway_token("wrong", settings)


def test_gateway_token_is_required_even_with_valid_user_headers(
    monkeypatch, fresh_settings
):
    monkeypatch.setenv("INTERACTION_IDENTITY_MODE", "gateway")
    monkeypatch.setenv("INTERACTION_GATEWAY_TOKEN", "gateway-secret")

    with TestClient(create_app()) as gateway_client:
        headers = headers_for("sales")
        response = gateway_client.get(PREFIX, headers=headers)
        assert response.status_code == 401
        assert response.json()["error"]["code"] == "unauthenticated"
        assert "X-Gateway-Token" in response.json()["error"]["message"]

        headers["X-Gateway-Token"] = "gateway-secret"
        response = gateway_client.get(PREFIX, headers=headers)
        assert response.status_code == 200


def test_dev_headers_mode_is_off_by_default(monkeypatch, fresh_settings):
    monkeypatch.delenv("INTERACTION_IDENTITY_MODE", raising=False)
    monkeypatch.delenv("INTERACTION_GATEWAY_TOKEN", raising=False)

    with TestClient(create_app()) as default_client:
        response = default_client.get(PREFIX, headers=headers_for("sales"))
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthenticated"
    assert "X-Gateway-Token" in response.json()["error"]["message"]


def test_production_refuses_dev_headers_mode(monkeypatch, fresh_settings):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("INTERACTION_IDENTITY_MODE", "dev")

    with pytest.raises(ConfigError):
        Settings.from_env()
    with pytest.raises(ConfigError):
        with TestClient(create_app()):
            pass


def test_validation_error_uses_the_same_envelope(client):
    short_query = client.get(
        f"{PREFIX}/search", headers=headers_for("sales"), params={"q": "x"}
    )
    assert short_query.status_code == 422
    assert short_query.json()["error"]["code"] == "validation_failed"
    assert short_query.json()["error"]["details"]["errors"]
    bad_id = client.get(
        f"{PREFIX}/not-a-uuid", headers=headers_for("sales")
    )
    assert bad_id.status_code == 422


def test_request_id_is_echoed_and_generated(client):
    response = client.get(PREFIX, headers=headers_for("sales"))
    assert response.status_code == 200
    assert response.headers["X-Request-Id"]

    headers = headers_for("sales")
    headers["X-Request-Id"] = "fixed-request-id"
    response = client.get(PREFIX, headers=headers)
    assert response.headers["X-Request-Id"] == "fixed-request-id"


def test_meta_lists_the_five_permissions(client):
    response = client.get("/api/v1/meta")
    assert response.status_code == 200
    assert response.json()["permissions"] == [
        "crm.interaction.bulk_write",
        "crm.interaction.manage",
        "crm.interaction.merge",
        "crm.interaction.read",
        "crm.interaction.write",
    ]


def _compiled_where(user) -> str:
    statement = apply_interaction_scope(select(Interaction), user)
    sql = str(statement.compile(dialect=postgresql.dialect())).lower()
    return sql.split("where", 1)[1]


def _user(role: str, sites: str):
    return parse_user_principal(
        user_id=str(USERS[role]),
        org_id=str(ORG_A),
        roles=role,
        sites=sites,
    )


def test_scope_helper_always_filters_org_and_soft_delete():
    where = _compiled_where(_user("sales", str(SITE_A1)))
    assert "interaction.org_id" in where
    assert "interaction.deleted_at is null" in where
    assert "interaction.site_id in" in where


def test_scope_helper_omits_site_filter_for_org_admin():
    where = _compiled_where(_user("org_admin", str(SITE_A1)))
    assert "interaction.site_id" not in where
    assert "interaction.org_id" in where


def test_scope_helper_denies_an_empty_site_list():
    from crm.security.identity import Principal
    from crm.security.permissions import Permission

    empty = Principal(
        user_id=USERS["sales"],
        org_id=ORG_A,
        roles=frozenset({"sales"}),
        site_ids=frozenset(),
        all_sites=False,
        permissions=frozenset({Permission.READ}),
    )
    where = _compiled_where(empty)
    # No sites must compile to a false predicate, never "no filter".
    assert "false" in where or "1 != 1" in where


def test_scope_helper_rejects_service():
    from crm.errors import Forbidden
    from crm.security.identity import Principal

    service = Principal(
        user_id=uuid.uuid4(),
        org_id=ORG_A,
        roles=frozenset({"service"}),
        site_ids=frozenset(),
        all_sites=False,
        permissions=frozenset(),
        kind="service",
    )
    with pytest.raises(Forbidden):
        apply_interaction_scope(select(Interaction), service)


def test_sales_with_two_sites_sees_both_but_not_b1(client, db_session):
    from tests.helpers import insert_interaction

    insert_interaction(db_session, site=SITE_A1, contact=CONTACT_1)
    insert_interaction(db_session, site=SITE_A2, contact=CONTACT_1)
    insert_interaction(db_session, site=SITE_B1, contact=CONTACT_1)
    response = client.get(
        PREFIX, headers=headers_for("sales", sites=f"{SITE_A1},{SITE_A2}")
    )
    assert response.json()["total"] == 2
    assert {item["site_id"] for item in response.json()["items"]} == {
        str(SITE_A1),
        str(SITE_A2),
    }


def test_wildcard_site_grant_is_only_valid_for_org_admin(client):
    response = client.get(PREFIX, headers=headers_for("sales", sites="*"))
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthenticated"
    assert "org_admin" in response.json()["error"]["message"]

    response = client.get(PREFIX, headers=headers_for("org_admin", sites="*"))
    assert response.status_code == 200
