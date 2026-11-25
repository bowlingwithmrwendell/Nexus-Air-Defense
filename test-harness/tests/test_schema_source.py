"""F-4: the blueprint schemas (and aero.reference.v1) live in one place (<repo>/schemas) and are
shared by the harness and the Rust services (crates/schemas)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from nexus_harness import schemas

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_harness_reads_the_repo_level_schemas():
    assert schemas.SCHEMA_DIR.resolve() == (REPO_ROOT / "schemas").resolve()


@pytest.mark.parametrize("name", schemas.SCHEMA_NAMES)
def test_each_schema_exists_once_and_is_valid(name):
    path = REPO_ROOT / "schemas" / f"{name}.json"
    assert path.is_file(), path
    doc = json.loads(path.read_text())
    assert doc["$id"] == name
    schemas.validator(name)  # raises if the schema itself is invalid


def test_no_duplicate_schema_copies_in_the_repo():
    copies = [
        p.relative_to(REPO_ROOT)
        for name in schemas.SCHEMA_NAMES
        for p in REPO_ROOT.rglob(f"{name}.json")
        if "target" not in p.parts and ".git" not in p.parts
    ]
    assert sorted(map(str, copies)) == sorted(f"schemas/{n}.json" for n in schemas.SCHEMA_NAMES)


def test_rust_crate_embeds_the_same_files():
    lib = (REPO_ROOT / "crates" / "schemas" / "src" / "lib.rs").read_text()
    for name in schemas.SCHEMA_NAMES:
        assert f'include_str!("../../../schemas/{name}.json")' in lib, name
