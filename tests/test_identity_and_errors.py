"""Identity stub, error envelope and scope helper tests."""

from __future__ import annotations

import os
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.dialects import postgresql

from crm.api.deps import _verify_gateway_token
from crm.config import ConfigError, Settings
from crm.errors import ApiError, Forbidden, Unauthenticated
from crm.main import create_app
from crm.models import Interaction
from crm.security.identity import SiteGrant, parse_user_principal
from crm.security.scopes import apply_interaction_scope
from tests.helpers import (
    CONTACT_1,
    ORG_A,
    ORG_B,
    OTHER_USER,
    SITE_A1,
    SITE_A2,
    SITE_B1,
    USERS,
    headers_for,
)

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


def test_malformed_gateway_sites_is_403(client):
    headers = headers_for("sales")
    headers["X-Sites"] = "site-a1"
    response = client.get(PREFIX, headers=headers)
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "site_out_of_scope"


def test_identity_without_sites_header_uses_the_iam_grant(client, db_session):
    """Site scope comes from IAM, so X-Sites is simply absent in the common case."""

    from tests.helpers import insert_interaction

    insert_interaction(db_session, site=SITE_A1)
    headers = headers_for("sales")
    headers.pop("X-Sites", None)
    response = client.get(PREFIX, headers=headers)
    assert response.status_code == 200
    assert response.json()["total"] == 1


def test_unknown_role_has_no_permissions(client):
    response = client.get(
        PREFIX,
        headers={
            "X-User-Id": str(USERS["sales"]),
            "X-Org-Id": str(ORG_A),
            "X-Roles": "intruder",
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


def test_service_identity_cannot_read(client, db_session):
    from tests.helpers import insert_interaction

    record = insert_interaction(db_session)
    for path in (
        PREFIX,
        f"{PREFIX}/search?q=matrix",
        f"{PREFIX}/duplicates",
        f"{PREFIX}/stats",
        f"{PREFIX}/timeline?contact_id={record.contact_id}",
        f"{PREFIX}/{record.id}",
        f"{PREFIX}/{record.id}/history",
    ):
        response = client.get(path, headers=headers_for("service"))
        assert response.status_code == 403, path
        assert response.json()["error"]["code"] == "permission_denied", path


def test_service_rejection_precedes_every_scope_predicate():
    """The refusal is the first statement, so no query is ever built for it."""

    from crm.security.identity import Principal
    from crm.security.scopes import apply_interaction_scope

    calls: list[str] = []

    class SpySelect:
        def __getattr__(self, name):
            def record(*args, **kwargs):
                calls.append(name)
                return self

            return record

    service = Principal(
        user_id=uuid.UUID("12345678-1234-4234-8234-123456789012"),
        org_id=ORG_A,
        roles=frozenset({"service"}),
        site_ids=frozenset(),
        all_sites=False,
        permissions=frozenset(),
        kind="service",
    )
    with pytest.raises(Forbidden):
        apply_interaction_scope(SpySelect(), service)
    assert calls == [], calls


def test_service_read_switch_is_off_by_default(monkeypatch, fresh_settings):
    """Reading is denied unless a deployment opts in, and the matrix stays closed."""

    from crm.permissions.loader import load_matrix
    from crm.security.permissions import ROLE_PERMISSIONS, Permission

    monkeypatch.delenv("INTERACTION_SERVICE_READ_ENABLED", raising=False)
    assert Settings.from_env().service_read_enabled is False
    # The switch is a deployment-time override; the declared contract still says
    # service has bulk_write only, so a regression cannot hide in the YAML.
    assert "crm.interaction.read" not in load_matrix()["roles"]["service"]["permissions"]
    assert Permission.READ not in ROLE_PERMISSIONS["service"]


def test_unknown_service_read_switch_value_stops_startup(monkeypatch, fresh_settings):
    """A typo must fail closed instead of silently keeping the open path."""

    monkeypatch.setenv("INTERACTION_SERVICE_READ_ENABLED", "ture")
    with pytest.raises(ConfigError) as caught:
        Settings.from_env()
    assert "INTERACTION_SERVICE_READ_ENABLED" in str(caught.value)


@pytest.mark.parametrize("blank", ["", "   ", "\t"])
def test_blank_service_read_switch_stops_startup(monkeypatch, fresh_settings, blank):
    """An explicitly blank switch is a misconfiguration, never the default.

    ``INTERACTION_SERVICE_READ_ENABLED=`` (a deployment template that forgot to
    fill the last line) previously fell through to the closed default only by
    accident; here it must stop the process, and the error must name both the
    variable and the accepted values so the operator can fix it.
    """

    monkeypatch.setenv("INTERACTION_SERVICE_READ_ENABLED", blank)
    with pytest.raises(ConfigError) as caught:
        Settings.from_env()
    message = str(caught.value)
    assert "INTERACTION_SERVICE_READ_ENABLED" in message
    assert "true/false/1/0/yes/no/on/off" in message
    # The application refuses to start, not just the helper.
    with pytest.raises(ConfigError):
        with TestClient(create_app()):
            pass

    monkeypatch.delenv("INTERACTION_SERVICE_READ_ENABLED")
    assert Settings.from_env().service_read_enabled is False


def test_service_with_read_enabled_sees_its_own_org_only(
    monkeypatch, fresh_settings, client, db_session
):
    """Opening read makes service an org-bound reader, never a writer."""

    from crm.config import get_settings
    from tests.helpers import insert_interaction

    mine = insert_interaction(db_session, owner=OTHER_USER, site=SITE_A1)
    foreign = insert_interaction(db_session, owner=OTHER_USER, org=ORG_B, site=SITE_B1)
    service_headers = headers_for("service")

    # Closed by default: the matrix grants bulk_write only.
    closed = client.get(PREFIX, headers=service_headers)
    assert closed.status_code == 403
    assert closed.json()["error"]["code"] == "permission_denied"

    # The switch is read per request, so no restart and no matrix edit is needed.
    monkeypatch.setenv("INTERACTION_SERVICE_READ_ENABLED", "true")
    get_settings.cache_clear()

    listed = client.get(PREFIX, headers=service_headers)
    assert listed.status_code == 200, listed.text
    assert listed.json()["total"] == 1
    assert [item["id"] for item in listed.json()["items"]] == [str(mine.id)]

    cross = client.get(f"{PREFIX}/{foreign.id}", headers=service_headers)
    assert cross.status_code == 404
    assert cross.json()["error"]["code"] == "interaction_not_found"

    # Read is the only thing the switch adds: update still needs
    # crm.interaction.write, which the service role never holds.
    write = client.patch(
        f"{PREFIX}/{mine.id}",
        headers=service_headers,
        json={"subject": "opened by service"},
    )
    assert write.status_code == 403
    assert write.json()["error"]["code"] == "permission_denied"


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

    # The default mode is gateway, and gateway mode refuses to start without a
    # configured token: a caller-supplied X-User-* header can never be trusted.
    with pytest.raises(ConfigError):
        with TestClient(create_app()):
            pass

    monkeypatch.setenv("INTERACTION_GATEWAY_TOKEN", "gateway-secret")
    with TestClient(create_app()) as default_client:
        response = default_client.get(PREFIX, headers=headers_for("sales"))
    assert response.status_code == 401
    assert response.json()["error"]["code"] == "unauthenticated"
    assert "X-Gateway-Token" in response.json()["error"]["message"]


def test_gateway_mode_refuses_to_start_without_a_configured_token(
    monkeypatch, fresh_settings
):
    """No token in the environment means no server, not an open door."""

    monkeypatch.setenv("INTERACTION_IDENTITY_MODE", "gateway")
    monkeypatch.delenv("INTERACTION_GATEWAY_TOKEN", raising=False)
    monkeypatch.setenv("INTERACTION_DATABASE_URL", "postgresql+psycopg://unused")

    with pytest.raises(ConfigError) as caught:
        Settings.from_env()
    assert "INTERACTION_GATEWAY_TOKEN" in str(caught.value)


def test_gateway_mode_starts_when_a_token_is_configured(monkeypatch, fresh_settings):
    monkeypatch.setenv("INTERACTION_IDENTITY_MODE", "gateway")
    monkeypatch.setenv("INTERACTION_GATEWAY_TOKEN", "gateway-secret")
    monkeypatch.setenv("INTERACTION_DATABASE_URL", "postgresql+psycopg://unused")

    settings = Settings.from_env()
    assert settings.gateway_token == "gateway-secret"
    assert settings.service_token == os.environ.get("INTERACTION_SERVICE_TOKEN", "")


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


def _user(role: str, sites: frozenset[uuid.UUID] | None = None):
    """Build a principal from the test IAM stub, optionally with a grant."""

    from tests.helpers import TEST_IAM_GRANTS

    table = TEST_IAM_GRANTS if sites is None else {
        USERS[role]: frozenset({SiteGrant(ORG_A, frozenset(sites))}),
    }
    return parse_user_principal(
        user_id=str(USERS[role]),
        org_id=str(ORG_A),
        roles=role,
        grants=table,
    )


def test_scope_helper_always_filters_org_and_soft_delete():
    where = _compiled_where(_user("sales"))
    assert "interaction.org_id" in where
    assert "interaction.deleted_at is null" in where
    assert "interaction.site_id in" in where


def test_scope_helper_omits_site_filter_for_org_admin():
    where = _compiled_where(_user("org_admin"))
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
    response = client.get(PREFIX, headers=headers_for("sales"))
    assert response.json()["total"] == 2
    assert {item["site_id"] for item in response.json()["items"]} == {
        str(SITE_A1),
        str(SITE_A2),
    }


class _RecordingDigest:
    """Stands in for hmac.compare_digest and records the argument lengths."""

    def __init__(self) -> None:
        self.calls: list[tuple[int, int]] = []

    def __call__(self, candidate: str, expected: str) -> bool:
        self.calls.append((len(candidate), len(expected)))
        return candidate == expected


@pytest.mark.parametrize(
    "nearly",
    [
        "gateway-secre",      # prefix of the secret, one byte short
        "gateway-secretx",    # secret plus a suffix
        "xgateway-secret",    # secret with a prefix
        "gateway-secreT",     # same length, last byte differs
        "gateway-000000",     # same length, first differing digit
        "9" * 14,             # same length, nothing in common
    ],
)
def test_gateway_token_uses_one_constant_time_comparison(nearly, fresh_settings):
    """Every rejected token reaches hmac.compare_digest exactly once.

    The recording stand-in sees the real byte length on both sides, so the
    rejection cannot depend on where the first differing byte is: a truncated,
    extended, same-length-tail-differing and same-length-head-differing token all
    take the same branch and produce the same error.
    """

    from crm.security import identity

    recorder = _RecordingDigest()
    original = identity.hmac.compare_digest
    identity.hmac.compare_digest = recorder
    try:
        with pytest.raises(Unauthenticated) as caught:
            _verify_gateway_token(nearly, _settings_with_id("gateway-secret"))
    finally:
        identity.hmac.compare_digest = original

    assert recorder.calls == [(len(nearly), len("gateway-secret"))]
    assert isinstance(caught.value, ApiError)
    assert caught.value.status_code == 401
    assert caught.value.code == "unauthenticated"


@pytest.mark.parametrize("token", [None, "", "   "])
def test_blank_gateway_token_is_401_before_any_comparison(token, fresh_settings):
    """A missing header is reported as missing without touching the secret."""

    from crm.security import identity

    recorder = _RecordingDigest()
    original = identity.hmac.compare_digest
    identity.hmac.compare_digest = recorder
    try:
        with pytest.raises(Unauthenticated) as caught:
            _verify_gateway_token(token, _settings_with_id("gateway-secret"))
    finally:
        identity.hmac.compare_digest = original

    assert recorder.calls == []
    assert caught.value.status_code == 401
    assert "missing X-Gateway-Token" in caught.value.message


def test_unset_server_token_is_401_at_the_type_boundary(fresh_settings):
    """A misconfigured server token fails closed before any request is compared.

    Settings already refuses to start with an empty gateway token (see
    crm.config.Settings.from_env), and the helper treats an unset expectation as
    False, so the request token is never compared against an empty secret.
    """

    from crm.security.identity import constant_time_equals

    with pytest.raises(Unauthenticated):
        _verify_gateway_token("gateway-secret", _settings_with_id(""))
    assert constant_time_equals("gateway-secret", "") is False
    assert constant_time_equals("", "gateway-secret") is False


def test_correct_gateway_token_is_accepted_through_the_same_comparison(fresh_settings):
    from crm.security import identity

    recorder = _RecordingDigest()
    original = identity.hmac.compare_digest
    identity.hmac.compare_digest = recorder
    try:
        _verify_gateway_token("gateway-secret", _settings_with_id("gateway-secret"))
    finally:
        identity.hmac.compare_digest = original
    assert recorder.calls == [
        (len("gateway-secret"), len("gateway-secret"))
    ]


def _settings_with_id(gateway_token: str) -> Settings:
    return Settings(
        database_url="postgresql+psycopg://unused",
        identity_mode="gateway",
        gateway_token=gateway_token,
    )
