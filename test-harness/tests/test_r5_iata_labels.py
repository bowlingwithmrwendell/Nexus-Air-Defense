"""R-5 (#132): IATA display labels from OurAirports, against the real data.

Runs `nasr-bundle --iata` on the real FAA NASR cycle (`data/nasr/2026-10-01`) and the real
OurAirports rows (`data/ourairports`), checks the bundle against `aero.reference.v1`, and checks
every label against an independent join written here in Python. Then checks the label is
display only: no code outside the register builder reads it.
"""
from __future__ import annotations

import csv
import gzip
import hashlib
import io
import json
import re
import subprocess
from collections import defaultdict

import pytest

from nexus_harness import schemas
from test_r1_aero_reference import CYCLE_DIR, REPO_ROOT, _tool

OA = REPO_ROOT / "test-harness" / "data" / "ourairports" / "airports_with_iata.csv.gz"
OA_SHA256 = "c7279260755b8e125f027d468bb0b576fb3feeb29644e149a038bd5afd52b295"


@pytest.fixture(scope="module")
def run(tmp_path_factory):
    work = tmp_path_factory.mktemp("r5")
    apt, oa, out = work / "APT_BASE.csv", work / "airports.csv", work / "bundle.json"
    apt.write_bytes(gzip.decompress((CYCLE_DIR / "APT_BASE.csv.gz").read_bytes()))
    data = gzip.decompress(OA.read_bytes())
    assert hashlib.sha256(data).hexdigest() == OA_SHA256, "test file differs from SOURCE.md"
    oa.write_bytes(data)
    r = subprocess.run([str(_tool()), str(apt), str(out), "--iata", str(oa)],
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    return json.loads(out.read_text()), r.stdout, data


def _independent(bundle: dict, data: bytes) -> dict[str, str | None]:
    """The same join, written separately: ICAO, or LID in the same country; one code or none."""
    rows = [r for r in csv.DictReader(io.StringIO(data.decode("utf-8"), newline=""))
            if re.fullmatch(r"[A-Z0-9]{3}", r["iata_code"].strip())]
    by_icao, by_local = defaultdict(set), defaultdict(set)
    for i, r in enumerate(rows):
        if r["icao_code"].strip():
            by_icao[r["icao_code"].strip()].add(i)
        if r["local_code"].strip():
            by_local[(r["iso_country"].strip(), r["local_code"].strip())].add(i)
    pick = {}
    for rec in bundle["records"]:
        hits = set(by_icao.get(rec["icao"], ())) | set(by_local.get((rec["country"], rec["lid"]), ()))
        codes = {rows[i]["iata_code"].strip() for i in hits}
        pick[rec["lid"]] = codes.pop() if len(codes) == 1 else None
    owners = defaultdict(list)
    for lid, c in pick.items():
        if c:
            owners[c].append(lid)
    for c, lids in owners.items():
        if len(lids) > 1:
            for lid in lids:
                pick[lid] = None
    return pick


def test_real_labels_are_valid_and_match_an_independent_join(run):
    bundle, stdout, data = run
    assert schemas.errors("aero.reference.v1", bundle) == []
    assert bundle["labels_source"] == {
        "publication": "OurAirports", "file": "airports.csv", "sha256": OA_SHA256,
        "licence": "Public domain (OurAirports); no guarantee of accuracy", "use": "DISPLAY_ONLY"}
    got = {r["lid"]: r["iata_label"] for r in bundle["records"]}
    want = _independent(bundle, data)
    diffs = [lid for lid in want if got[lid] != want[lid]]
    assert diffs == [], f"{len(diffs)} labels differ, e.g. {diffs[:5]}"
    labelled = sum(1 for v in got.values() if v)
    assert f"labelled                         {labelled}" in stdout
    assert labelled > 2_000


@pytest.mark.parametrize("lid, label", [
    ("DFW", "DFW"), ("DAL", "DAL"), ("AFW", "AFW"),
    ("0TE7", "JCY"),       # LBJ Ranch: no ICAO, matched by its LID; its IATA code is not its LID
    ("GKY", None),         # Arlington Municipal: no IATA code
])
def test_known_fields(run, lid, label):
    bundle, _, _ = run
    assert {r["lid"]: r for r in bundle["records"]}[lid]["iata_label"] == label


def test_every_code_left_unused_is_reported(run):
    bundle, stdout, _ = run
    # This cycle and these rows: 20 US codes match no field (closed or unlisted strips and
    # seaplane bases); no conflicts. Each is listed with its OurAirports line.
    unmatched = re.findall(r"IATA ([A-Z0-9]{3}) matches no field", stdout)
    assert len(unmatched) == 20, unmatched
    assert "to look at                       20" in stdout
    labels = {r["iata_label"] for r in bundle["records"] if r["iata_label"]}
    assert not labels & set(unmatched)


def test_the_label_is_display_only(run):
    # Nothing outside the register builder (and the console that shows it, R-6) reads the label.
    # R-6 added the edge reading it into the console's display field (Field.iata).
    allowed = {"crates/aero-reference/src/lib.rs", "crates/aero-reference/src/iata.rs",
               "crates/aero-reference/src/bin/nasr-bundle.rs", "crates/aero-import/src/edge.rs"}
    files = subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard", "*.rs"],
                           cwd=REPO_ROOT, capture_output=True, text=True, check=True).stdout.split()
    users = {f for f in files
             if not f.startswith("crates/aero-reference/tests/")
             and "iata_label" in (REPO_ROOT / f).read_text(encoding="utf-8", errors="replace")}
    assert users <= allowed, f"iata_label read outside the register builder: {sorted(users - allowed)}"
    # R-6: finding the nearest airfield uses positions only, never the IATA code.
    src = (REPO_ROOT / "services" / "edge" / "src" / "airfields.rs").read_text()
    nearest = src[src.index("pub fn nearest"):src.index("#[cfg(test)]")]
    assert "iata" not in nearest and "lid" not in nearest
    # And the register is still keyed by LID: an IATA code is no way in (LBJ Ranch is 0TE7, not JCY).
    bundle, _, _ = run
    assert "JCY" not in {r["lid"] for r in bundle["records"]}
