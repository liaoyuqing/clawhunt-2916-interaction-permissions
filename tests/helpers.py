"""Synthetic fixture data and request helpers.

All identifiers and names are fictional; no real person or company appears.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from crm.models import Interaction
from crm.security.identity import SiteGrant

ORG_A = uuid.UUID("11111111-1111-4111-8111-111111111111")
ORG_B = uuid.UUID("22222222-2222-4222-8222-222222222222")
SITE_A1 = uuid.UUID("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
SITE_A2 = uuid.UUID("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")
SITE_B1 = uuid.UUID("cccccccc-cccc-4ccc-8ccc-cccccccccccc")
CONTACT_1 = uuid.UUID("dddddddd-dddd-4ddd-8ddd-dddddddddddd")
CONTACT_2 = uuid.UUID("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee")
OTHER_USER = uuid.UUID("99999999-9999-4999-8999-999999999999")
SERVICE_ID = uuid.UUID("12345678-1234-4234-8234-123456789012")

USERS = {
    "org_admin": uuid.UUID("00000000-0000-4000-8000-000000000001"),
    "ops_manager": uuid.UUID("00000000-0000-4000-8000-000000000002"),
    "account_manager": uuid.UUID("00000000-0000-4000-8000-000000000003"),
    "sales": uuid.UUID("00000000-0000-4000-8000-000000000004"),
    "finance": uuid.UUID("00000000-0000-4000-8000-000000000005"),
    "viewer": uuid.UUID("00000000-0000-4000-8000-000000000006"),
    "service": SERVICE_ID,
}

SERVICE_TOKEN = "test-service-token"


# IAM stub the tests install: every role is granted both sites of ORG_A, while
# org_admin needs no entry because org_admin is always organisation wide.
TEST_IAM_GRANTS = {
    user_id: frozenset({SiteGrant(ORG_A, frozenset({SITE_A1, SITE_A2}))})
    for role, user_id in USERS.items()
    if role != "service"
}


def headers_for(
    role: str,
    *,
    user: uuid.UUID | None = None,
    org: uuid.UUID = ORG_A,
    sites: str | None = None,
) -> dict[str, str]:
    """Identity headers for one role.

    ``sites`` is the optional gateway declaration (X-Sites). It is only an
    upper bound on the IAM grant, so passing it can shrink the scope but never
    widen it; omitting it means "use the full IAM grant".
    """

    if role == "service":
        return {
            "X-Service-Id": str(SERVICE_ID),
            "X-Service-Token": SERVICE_TOKEN,
            "X-Org-Id": str(org),
        }
    headers = {
        "X-User-Id": str(user or USERS[role]),
        "X-Org-Id": str(org),
        "X-Roles": role,
    }
    if sites is not None:
        headers["X-Sites"] = sites
    return headers


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def insert_interaction(
    session,
    *,
    owner: uuid.UUID = OTHER_USER,
    org: uuid.UUID = ORG_A,
    site: uuid.UUID = SITE_A1,
    contact: uuid.UUID = CONTACT_1,
    kind: str = "meeting",
    subject: str = "Quarterly catch-up",
    minutes: str = "matrix fixture minutes",
    occurred_at: datetime | None = None,
    deleted_at: datetime | None = None,
) -> Interaction:
    record = Interaction(
        org_id=org,
        site_id=site,
        contact_id=contact,
        kind=kind,
        subject=subject,
        minutes=minutes,
        owner_user_id=owner,
        occurred_at=occurred_at or utcnow(),
        created_by=owner,
        updated_by=owner,
        deleted_at=deleted_at,
    )
    session.add(record)
    session.commit()
    return record


def bulk_item(
    *,
    owner: uuid.UUID = OTHER_USER,
    site: uuid.UUID = SITE_A1,
    contact: uuid.UUID = CONTACT_1,
    subject: str = "Bulk imported interaction",
) -> dict[str, Any]:
    return {
        "contact_id": str(contact),
        "site_id": str(site),
        "owner_user_id": str(owner),
        "kind": "call",
        "subject": subject,
        "minutes": "bulk fixture minutes",
        "occurred_at": (utcnow() - timedelta(minutes=5)).isoformat(),
    }
