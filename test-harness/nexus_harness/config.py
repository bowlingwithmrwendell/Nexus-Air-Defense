"""Load blueprint thresholds and the test catalog."""
from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
import re
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parent.parent
TARGETS_FILE = ROOT / "config" / "targets.yaml"
CATALOG_FILE = ROOT / "catalog" / "test_catalog.yaml"

MODES = ("auto", "hybrid", "manual")


@lru_cache(maxsize=1)
def targets() -> dict[str, Any]:
    """Blueprint pass/fail numbers (config/targets.yaml)."""
    with TARGETS_FILE.open() as fh:
        return yaml.safe_load(fh)


@dataclass(frozen=True)
class CatalogEntry:
    id: str
    title: str
    mode: str
    flow: tuple[str, ...]
    passes: str
    tbd: bool = False
    blocked: str | None = None
    section: str = field(default="")


def _section(test_id: str) -> str:
    # TC-4.1-01 -> 4.1 ; TC-G-03 -> G ; TC-S-02 -> S
    return test_id.split("-")[1]


@lru_cache(maxsize=1)
def catalog() -> dict[str, CatalogEntry]:
    """Every test in the plan, keyed by ID, in plan order."""
    with CATALOG_FILE.open() as fh:
        raw = yaml.safe_load(fh)["tests"]
    entries: dict[str, CatalogEntry] = {}
    for item in raw:
        if item["mode"] not in MODES:
            raise ValueError(f"{item['id']}: unknown mode {item['mode']!r}")
        if item["id"] in entries:
            raise ValueError(f"duplicate test ID {item['id']}")
        entries[item["id"]] = CatalogEntry(
            id=item["id"],
            title=item["title"],
            mode=item["mode"],
            flow=tuple(item["flow"]),
            passes=item["pass"],
            tbd=bool(item.get("tbd", False)),
            blocked=item.get("blocked"),
            section=_section(item["id"]),
        )
    return entries


_CASE_RE = re.compile(r"""@pytest\.mark\.case\(\s*["'](TC-[A-Z0-9.]+-\d+)["']\s*\)""")


def implemented_ids(tests_dir: Path | None = None) -> set[str]:
    """Catalog IDs that have an automated test (found by scanning tests/test_*.py)."""
    found: set[str] = set()
    for f in (tests_dir or ROOT / "tests").glob("test_*.py"):
        found.update(_CASE_RE.findall(f.read_text()))
    return found
