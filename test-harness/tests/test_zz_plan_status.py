"""Keeps the harness in step with the test plan: all 59 cases, nothing silently dropped.

Collected last (zz) so its report lists what is still manual or not yet automated.
"""
from __future__ import annotations

from collections import Counter

import pytest

from nexus_harness.config import catalog, implemented_ids

EXPECTED_TOTAL = 59
EXPECTED_MODES = {"auto": 33, "hybrid": 23, "manual": 3}  # HZ-3: TC-G-16 and HZ-5: TC-G-13 manual -> hybrid
EXPECTED_SECTIONS = {"4.1": 10, "4.2": 8, "4.3": 8, "4.4": 9, "G": 16, "S": 8}


def test_catalog_matches_plan():
    cat = catalog()
    assert len(cat) == EXPECTED_TOTAL
    assert Counter(e.mode for e in cat.values()) == EXPECTED_MODES
    assert Counter(e.section for e in cat.values()) == EXPECTED_SECTIONS


def test_every_case_has_a_flow_and_pass_check():
    for e in catalog().values():
        assert len(e.flow) >= 1, e.id
        assert e.passes.strip(), e.id


def test_no_automated_test_for_unknown_ids():
    assert implemented_ids() <= set(catalog())


def test_manual_cases_are_not_automated():
    manual = {i for i, e in catalog().items() if e.mode == "manual"}
    assert not (manual & implemented_ids())


_PENDING = [e for e in catalog().values() if e.id not in implemented_ids()]


@pytest.mark.parametrize("entry", _PENDING, ids=[e.id for e in _PENDING])
def test_not_yet_automated(entry):
    if entry.mode == "manual":
        pytest.skip(f"manual — run sheet: python -m nexus_harness.runsheets --mode manual ({entry.title})")
    if entry.blocked:
        pytest.skip(f"blocked — {entry.blocked}")
    pytest.skip(f"{entry.mode} — not yet automated ({entry.title})")
