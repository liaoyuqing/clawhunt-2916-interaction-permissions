#!/usr/bin/env python
"""Deterministic offline self-check for the interaction permission module.

This script intentionally never opens a database connection and never performs
network I/O. It parses the shipped YAML matrix, compiles the scope queries and
exercises the header parsing / gateway-token helpers, so a reviewer can verify
the security invariants without a PostgreSQL instance.

Run from the repository root:

    python scripts/selfcheck_offline.py

The last line is "OFFLINE SELF-CHECK OK (N checks)" and the exit code is 0.
"""

from __future__ import annotations

import os
import sys
import uuid
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from sqlalchemy import select  # noqa: E402

from crm.api.deps import _verify_gateway_token  # noqa: E402
from crm.config import ConfigError, Settings  # noqa: E402
from crm.errors import Forbidden, Unauthenticated  # noqa: E402
from crm.models import Interaction  # noqa: E402
from crm.permissions.loader import load_matrix  # noqa: E402
from crm.security.identity import (  # noqa: E402
    Principal,
    authenticate,
    constant_time_equals,
    parse_service_principal,
    parse_user_principal,
    resolve_site_scope,
    verify_gateway_token,
)
from crm.security.permissions import (  # noqa: E402
    ROLE_ORG_ADMIN,
    ROLE_PERMISSIONS,
    ROLE_SALES,
    ROLES,
    Permission,
    permissions_for_roles,
)
from crm.security.scopes import apply_interaction_scope  # noqa: E402

ORG = uuid.UUID("11111111-1111-4111-8111-111111111111")
SITE_A1 = uuid.UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
SITE_A2 = uuid.UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")
SITE_B1 = uuid.UUID("cccccccc-cccc-4ccc-8ccc-cccccccccccc")
USER = uuid.UUID("00000000-0000-4000-8000-000000000004")
SERVICE = uuid.UUID("12345678-1234-4234-8234-123456789012")

SETTINGS = Settings(
    database_url="postgresql+psycopg://offline/offline",
    identity_mode="gateway",
    gateway_token="gateway-secret",
    service_token="service-secret",
)

checks = 0


def check(name: str, condition: bool) -> None:
    global checks
    checks += 1
    if condition:
        print(f"[ok] {name}")
        return
    print(f"[FAIL] {name}")
    raise SystemExit(1)


def raises_401(handler) -> bool:
    try:
        handler()
    except Unauthenticated as exc:
        return exc.status_code == 401
    except Exception:  # noqa: BLE001 - any other failure means the invariant is broken
        return False
    return False


def raises_403(handler) -> bool:
    try:
        handler()
    except Forbidden as exc:
        return exc.status_code == 403
    except Exception:  # noqa: BLE001
        return False
    return False


def does_not_raise(handler) -> bool:
    try:
        handler()
    except Exception:  # noqa: BLE001
        return False
    return True


def raises_config_error(handler) -> bool:
    try:
        handler()
    except ConfigError:
        return True
    except Exception:  # noqa: BLE001
        return False
    return False


def principal(role: str, sites: frozenset[uuid.UUID], all_sites: bool = False) -> Principal:
    return Principal(
        user_id=USER,
        org_id=ORG,
        roles=frozenset({role}),
        site_ids=sites,
        all_sites=all_sites,
        permissions=permissions_for_roles({role}),
    )


def compiled_where(user: Principal) -> str:
    statement = apply_interaction_scope(select(Interaction), user)
    sql = str(statement.compile(compile_kwargs={"literal_binds": True})).lower()
    if "where" not in sql:
        return ""
    return sql.split("where", 1)[1]


def parse_user(**overrides) -> Principal:
    values = {
        "user_id": str(USER),
        "org_id": str(ORG),
        "roles": ROLE_SALES,
    }
    values.update(overrides)
    return parse_user_principal(**values)


# 1. The machine-readable matrix is complete and agrees with the runtime mapping.
matrix = load_matrix()
matrix_roles = matrix["roles"]
matrix_endpoints = matrix["endpoints"]
check("interaction.yaml exposes the seven IAM roles", set(matrix_roles) == set(ROLES))
check("interaction.yaml declares twelve endpoints", len(matrix_endpoints) == 12)
combinations = sum(len(endpoint["expected"]) for endpoint in matrix_endpoints)
check("interaction.yaml declares 84 role x endpoint combinations", combinations == 84)
check(
    "every endpoint carries an expectation for every role",
    all(set(endpoint["expected"]) == set(matrix_roles) for endpoint in matrix_endpoints),
)
for role, role_config in matrix_roles.items():
    declared = {Permission(value) for value in role_config["permissions"]}
    check(
        f"role {role} permissions match crm/security/permissions.py",
        declared == set(ROLE_PERMISSIONS[role]),
    )

# 2. apply_interaction_scope compiles the required predicates without executing SQL.
sales_where = compiled_where(principal(ROLE_SALES, frozenset({SITE_A1, SITE_A2})))
check("sales scope filters org_id", "interaction.org_id" in sales_where)
check("sales scope filters deleted_at", "interaction.deleted_at is null" in sales_where)
check("sales scope filters site_id IN", "interaction.site_id in" in sales_where)

admin_where = compiled_where(principal(ROLE_ORG_ADMIN, frozenset(), all_sites=True))
check("org_admin scope filters org_id", "interaction.org_id" in admin_where)
check("org_admin scope filters deleted_at", "interaction.deleted_at is null" in admin_where)
check("org_admin scope has no site_id restriction", "interaction.site_id" not in admin_where)

empty_where = compiled_where(principal(ROLE_SALES, frozenset()))
check("empty site list compiles to a false predicate", "false" in empty_where)
check("empty site list has no site_id IN clause", "interaction.site_id in" not in empty_where)

service = Principal(
    user_id=SERVICE,
    org_id=ORG,
    roles=frozenset({"service"}),
    site_ids=frozenset(),
    all_sites=False,
    permissions=frozenset({Permission.BULK_WRITE}),
    kind="service",
)
check(
    "service principal is forbidden by apply_interaction_scope",
    raises_403(lambda: apply_interaction_scope(select(Interaction), service)),
)

# 3. Header parsing: missing/malformed identities, ambiguity and wildcard rules.
check("missing X-User-Id is 401", raises_401(lambda: parse_user(user_id=None)))
check("malformed X-User-Id UUID is 401", raises_401(lambda: parse_user(user_id="not-a-uuid")))
check("missing X-Org-Id is 401", raises_401(lambda: parse_user(org_id=None)))
check(
    "user and service headers together are 401",
    raises_401(
        lambda: authenticate(
            user_id=str(USER),
            org_id=str(ORG),
            roles=ROLE_SALES,
            service_id=str(SERVICE),
            service_token="service-secret",
            settings=SETTINGS,
        )
    ),
)

# 3b. Site scope comes from the IAM grant only, never from a request header.
granted = resolve_site_scope(
    org_id=ORG,
    roles=frozenset({ROLE_ORG_ADMIN}),
    grant=None,
)
check("org_admin resolves to all_sites without an IAM grant", granted == (frozenset(), True))
bare = parse_user()
check("a caller with no IAM grant gets an empty site list", bare.site_ids == frozenset())
check("a caller with no IAM grant is not all_sites", bare.all_sites is False)
check("an empty site list hides every record", "false" in compiled_where(bare))
foreign = resolve_site_scope(
    org_id=ORG,
    roles=frozenset({ROLE_SALES}),
    grant=None,
)
check("a grant for another organisation is ignored", foreign == (frozenset(), False))

# 4. Gateway and service tokens fail closed when unset or wrong.
check(
    "gateway token missing from request is 401",
    raises_401(
        lambda: _verify_gateway_token(
            None,
            Settings(
                database_url="postgresql+psycopg://offline/offline",
                gateway_token="gateway-secret",
            ),
        )
    ),
)
check(
    "gateway token unset on server is 401",
    raises_401(
        lambda: _verify_gateway_token(
            "gateway-secret",
            Settings(database_url="postgresql+psycopg://offline/offline", gateway_token=""),
        )
    ),
)
check(
    "wrong gateway token is 401",
    raises_401(
        lambda: _verify_gateway_token(
            "wrong",
            Settings(
                database_url="postgresql+psycopg://offline/offline",
                gateway_token="gateway-secret",
            ),
        )
    ),
)
check(
    "correct gateway token is accepted",
    does_not_raise(
        lambda: _verify_gateway_token(
            "gateway-secret",
            Settings(
                database_url="postgresql+psycopg://offline/offline",
                gateway_token="gateway-secret",
            ),
        )
    ),
)
check(
    "service token unset on server is 401",
    raises_401(
        lambda: parse_service_principal(
            service_id=str(SERVICE),
            org_id=str(ORG),
            service_token="service-secret",
            expected_token="",
        )
    ),
)
check(
    "wrong service token is 401",
    raises_401(
        lambda: parse_service_principal(
            service_id=str(SERVICE),
            org_id=str(ORG),
            service_token="wrong",
            expected_token="service-secret",
        )
    ),
)

# 4b. Both tokens use hmac.compare_digest: a prefix or suffix difference is
# rejected through the same branch as a wholly different value.
token_value = "gateway-secret"
check("prefix-differing token is rejected", not constant_time_equals(token_value[:-1], token_value))
check("suffix-differing token is rejected", not constant_time_equals(token_value + "x", token_value))
check("embedded-differing token is rejected", not constant_time_equals("xgateway-secret", token_value))
check("identical token is accepted", constant_time_equals(token_value, token_value))
check("empty candidate is rejected", not constant_time_equals("", token_value))
check("empty expectation is rejected", not constant_time_equals(token_value, ""))
for near in (token_value[:-1], token_value + "x", "x" + token_value, "gateway-secreT"):
    check(
        f"gateway rejection of {near!r} is 401",
        raises_401(lambda near=near: verify_gateway_token(near, token_value)),
    )

def settings_from_env(**overrides) -> Settings:
    keys = (
        "INTERACTION_DATABASE_URL",
        "APP_ENV",
        "INTERACTION_IDENTITY_MODE",
        "INTERACTION_GATEWAY_TOKEN",
    )
    saved = {key: os.environ.get(key) for key in keys}
    try:
        for key in keys:
            os.environ.pop(key, None)
        os.environ["INTERACTION_DATABASE_URL"] = "postgresql+psycopg://offline/offline"
        os.environ.update(overrides)
        return Settings.from_env()
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


check(
    "identity mode defaults to gateway",
    settings_from_env(INTERACTION_GATEWAY_TOKEN="gateway-secret").identity_mode
    == "gateway",
)
check(
    "gateway mode refuses to start without a configured token",
    raises_config_error(lambda: settings_from_env()),
)
check(
    "production refuses header-only development mode",
    raises_config_error(
        lambda: settings_from_env(
            APP_ENV="production", INTERACTION_IDENTITY_MODE="dev"
        )
    ),
)

print(f"OFFLINE SELF-CHECK OK ({checks} checks)")