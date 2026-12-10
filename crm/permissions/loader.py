"""Loader for the machine-readable interaction permission matrix."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

MATRIX_PATH = Path(__file__).resolve().parent / "matrix" / "interaction.yaml"


@lru_cache(maxsize=1)
def load_matrix(path: str | None = None) -> dict[str, Any]:
    with open(path or MATRIX_PATH, "r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    if not isinstance(data, dict):
        raise ValueError("interaction.yaml must contain a mapping")
    return data
