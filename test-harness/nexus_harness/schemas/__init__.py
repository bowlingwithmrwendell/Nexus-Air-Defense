"""Validators for the three blueprint data schemas (Section 3)."""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

_DIR = Path(__file__).resolve().parent
SCHEMA_NAMES = ("telemetry.track.v1", "system.health.v1", "security.audit.v1")


@lru_cache(maxsize=None)
def validator(name: str) -> Draft202012Validator:
    if name not in SCHEMA_NAMES:
        raise KeyError(f"unknown schema {name!r}; expected one of {SCHEMA_NAMES}")
    schema = json.loads((_DIR / f"{name}.json").read_text())
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=FormatChecker())


def errors(name: str, payload: dict[str, Any]) -> list[str]:
    """Human-readable schema violations; empty list means valid."""
    return [
        f"{'/'.join(map(str, e.absolute_path)) or '<root>'}: {e.message}"
        for e in sorted(validator(name).iter_errors(payload), key=lambda e: list(e.path))
    ]


def assert_valid(name: str, payload: dict[str, Any]) -> None:
    errs = errors(name, payload)
    if errs:
        raise AssertionError(f"{name} violations:\n  " + "\n  ".join(errs))
