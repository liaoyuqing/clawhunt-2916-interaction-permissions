"""Run the pytest suite against a PostgreSQL 16 instance.

Usage:

    docker compose up -d --wait postgres
    python scripts/run_pytest.py

The DSN comes from INTERACTION_DATABASE_URL. When that variable is empty the
script assembles one from PGHOST/PGPORT/PGUSER/PGDATABASE, whose defaults
point at the port the compose postgres:16 service publishes on the host.
INTERACTION_IDENTITY_MODE defaults to the header-only development mode, which
the application refuses to start with when APP_ENV is a production value.
"""

from __future__ import annotations

import os
import subprocess
import sys

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = "5432"
DEFAULT_USER = "postgres"
DEFAULT_DATABASE = "postgres"


def build_dsn() -> str:
    """Return the SQLAlchemy DSN for the test database."""

    explicit = os.environ.get("INTERACTION_DATABASE_URL", "").strip()
    if explicit:
        return explicit
    host = os.environ.get("PGHOST", "").strip() or DEFAULT_HOST
    port = os.environ.get("PGPORT", "").strip() or DEFAULT_PORT
    user = os.environ.get("PGUSER", "").strip() or DEFAULT_USER
    database = os.environ.get("PGDATABASE", "").strip() or DEFAULT_DATABASE
    return f"postgresql+psycopg://{user}@{host}:{port}/{database}"


def main() -> int:
    env = dict(os.environ)
    env["INTERACTION_DATABASE_URL"] = build_dsn()
    env.setdefault("INTERACTION_IDENTITY_MODE", "dev")
    env.setdefault("APP_ENV", "test")
    print(f"[run_pytest] database={env['INTERACTION_DATABASE_URL']}")
    print(f"[run_pytest] identity_mode={env['INTERACTION_IDENTITY_MODE']}")
    completed = subprocess.run(
        [sys.executable, "-m", "pytest", "-q"],
        env=env,
        cwd=os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    )
    return completed.returncode


if __name__ == "__main__":
    raise SystemExit(main())
