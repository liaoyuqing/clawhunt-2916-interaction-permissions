"""Test harness for the interaction module.

Requires a PostgreSQL 16 database in INTERACTION_TEST_DATABASE_URL (or
INTERACTION_DATABASE_URL). The dedicated schema crm_int is dropped and rebuilt
from the Alembic migrations at session start, then each test truncates the two
tables. Never point this at a database whose crm_int schema you care about.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
TEST_DATABASE_URL = (
    os.environ.get("INTERACTION_TEST_DATABASE_URL", "").strip()
    or os.environ.get("INTERACTION_DATABASE_URL", "").strip()
)
if TEST_DATABASE_URL:
    os.environ["INTERACTION_DATABASE_URL"] = TEST_DATABASE_URL
os.environ["APP_ENV"] = "test"
os.environ["INTERACTION_IDENTITY_MODE"] = "dev"
os.environ["INTERACTION_SERVICE_TOKEN"] = "test-service-token"
os.environ["INTERACTION_GATEWAY_TOKEN"] = ""
os.environ["INTERACTION_MAX_BULK_ITEMS"] = "5"
os.environ["INTERACTION_DUPLICATE_WINDOW_MINUTES"] = "120"

sys.path.insert(0, str(REPO_ROOT))


def run_alembic(*args: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["INTERACTION_DATABASE_URL"] = TEST_DATABASE_URL
    env["PYTHONPATH"] = str(REPO_ROOT)
    return subprocess.run(
        [sys.executable, "-m", "alembic", *args],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )


@pytest.fixture(scope="session", autouse=True)
def migrated_schema():
    if not TEST_DATABASE_URL:
        pytest.skip(
            "INTERACTION_TEST_DATABASE_URL is not set; PostgreSQL 16 is required"
        )
    from sqlalchemy import create_engine, text

    engine = create_engine(TEST_DATABASE_URL)
    with engine.begin() as connection:
        connection.execute(text("DROP SCHEMA IF EXISTS crm_int CASCADE"))
        # Alembic keeps its version table in the default schema; without this
        # reset a second run would believe the dropped schema is still at head.
        connection.execute(text("DROP TABLE IF EXISTS public.alembic_version"))
    engine.dispose()

    result = run_alembic("upgrade", "head")
    if result.returncode != 0:
        raise RuntimeError(
            "alembic upgrade head failed:\nSTDOUT:\n"
            + result.stdout
            + "\nSTDERR:\n"
            + result.stderr
        )
    yield


@pytest.fixture(autouse=True)
def iam_test_grants(monkeypatch):
    """Install the test IAM stub; production reads the grant from IAM, never headers."""

    from crm.security import identity
    from tests.helpers import TEST_IAM_GRANTS

    monkeypatch.setattr(identity, "iam_site_grants", lambda: TEST_IAM_GRANTS)


@pytest.fixture()
def db_session():
    from crm.db import get_session_factory

    session = get_session_factory()()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture()
def client():
    from fastapi.testclient import TestClient

    from crm.main import app

    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def fresh_settings():
    """Clear the cached Settings before and after a test that changes env vars."""

    from crm.config import get_settings

    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def isolate_state():
    from sqlalchemy import text

    yield

    from crm.db import get_engine

    with get_engine().begin() as connection:
        connection.execute(
            text("TRUNCATE TABLE crm_int.interaction_revision, crm_int.interaction CASCADE")
        )
