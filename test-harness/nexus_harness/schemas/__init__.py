"""Validators for the blueprint data schemas (Section 3) and aero.reference.v1 (FR-1.4).

The schema files live in one place for the whole repo: ``<repo>/schemas/``.
The Rust services embed the same files (``crates/schemas``), so the harness and
the services can never drift apart. Set ``NEXUS_SCHEMA_DIR`` to point elsewhere
(for example, an installed copy on an air-gapped test host).
"""
from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker

# test-harness/nexus_harness/schemas/__init__.py -> parents[3] is the repo root
_REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMA_DIR = Path(os.environ.get("NEXUS_SCHEMA_DIR", _REPO_ROOT / "schemas"))
SCHEMA_NAMES = ("telemetry.track.v1", "telemetry.track.v2", "telemetry.track.v3", "system.health.v1", "system.health.v2", "security.audit.v1", "aero.reference.v1", "release.manifest.v1")


@lru_cache(maxsize=None)
def validator(name: str) -> Draft202012Validator:
    if name not in SCHEMA_NAMES:
        raise KeyError(f"unknown schema {name!r}; expected one of {SCHEMA_NAMES}")
    schema = json.loads((SCHEMA_DIR / f"{name}.json").read_text())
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
