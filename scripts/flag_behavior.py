"""Show that INTERACTION_SERVICE_READ_ENABLED fails closed on every input.

Run: python scripts/flag_behavior.py

The variable is parsed in crm/config.py:_flag. Only an absent variable may fall
back to the default; an empty string is a present-but-blank value, so
os.environ.get(name) returns "" (not None) and the parser raises ConfigError.
This script prints the observable behaviour of each input and exits non-zero
if any expectation is violated.
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crm.config import ConfigError, Settings  # noqa: E402

NAME = "INTERACTION_SERVICE_READ_ENABLED"

# Settings.from_env needs these to get past unrelated required fields; no
# connection is opened and no token value is used.
os.environ.setdefault("INTERACTION_DATABASE_URL", "postgresql+psycopg://unused/unused")
os.environ.setdefault("INTERACTION_GATEWAY_TOKEN", "flag-behavior-demo")

CASES: list[tuple[str, str | None, object]] = [
    ("unset", None, False),
    ("blank", "", ConfigError),
    ("spaces", "   ", ConfigError),
    ("tab", "\t", ConfigError),
    ("invalid", "ture", ConfigError),
    ("true", "true", True),
]


def main() -> int:
    failures = 0
    summary: list[str] = []
    for label, raw, expected in CASES:
        os.environ.pop(NAME, None)
        if raw is not None:
            os.environ[NAME] = raw
        shown = "<unset>" if raw is None else repr(raw)
        try:
            enabled = Settings.from_env().service_read_enabled
            outcome = f"service_read_enabled={enabled}"
            actual: object = enabled
        except ConfigError as exc:
            outcome = f"ConfigError: {exc}"
            actual = ConfigError
        ok = actual is expected
        failures += 0 if ok else 1
        print(f"{label:8s} {shown} -> {outcome}")
        summary.append(f"{label}={expected.__name__ if expected is ConfigError else str(expected).lower()}")
    os.environ.pop(NAME, None)
    print("RESULT: " + " ".join(summary))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
