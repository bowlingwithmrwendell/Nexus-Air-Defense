"""PM-2 (FR-2.1): incursion vectors on the real edge, against real class airspace.

Services target only. The airspace is the real FAA NASR class B/C/D around DFW (R-4 data, a
public publication), signed with a throwaway key standing in for the import key and dated
today. The traffic is the edge's own synthetic scenario at its rated 750 aircraft (G-2 R-3), fed one
scan a second so the tracks have real velocities.
"""
from __future__ import annotations

import json
import math
import time

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from test_c3_alerts_services import edge, edge_call, mine, panel  # noqa: F401  (fixture)
from test_r3_aero_services import day, seal
from test_r4_class_airspace import _bundle, _unpack

SITE = (32.9, -97.04)
WATCH_NM = 100.0
NM_PER_RAD = 3440.065


def _range(lat1, lon1, lat2, lon2):
    p1, p2, dl = math.radians(lat1), math.radians(lat2), math.radians(lon2 - lon1)
    a = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * math.asin(math.sqrt(a)) * NM_PER_RAD


@pytest.fixture(scope="module")
def bundle(tmp_path_factory) -> dict:
    files = _unpack(tmp_path_factory.mktemp("pm2"))
    out = tmp_path_factory.mktemp("pm2out") / "bundle.json"
    r = _bundle(files["APT_BASE.csv"], files["Class_Airspace.shp"], files["CLS_ARSP.csv"], out)
    assert r.returncode == 0, r.stderr
    b = json.loads(out.read_text())
    b["cycle_effective"], b["cycle_expires"] = day(0), day(28)
    return b


def load(t, b: dict) -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    t.aero_key(key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))
    assert t.aero_push(seal(key, json.dumps(b).encode()))["applied"] is True


def expected_watched(b: dict) -> int:
    n = 0
    for a in b["airspace"]:
        pts = [p for ring in a["rings"] for p in ring["points"]]
        has_outer = any(not ring["hole"] for ring in a["rings"])
        if has_outer and any(_range(*SITE, p[1], p[0]) <= WATCH_NM for p in pts):
            n += 1
    return n


def fly(t, scans: int) -> list[dict]:
    seen = []
    for k in range(scans):
        assert t.ingest_scenario(seed=7, count=750, t_s=float(k))["refused_blocks"] == 0
        time.sleep(1.0)
        seen += edge_call(t, "incursions")["incursions"]
    return seen


def test_real_class_airspace_is_watched_and_incursion_vectors_are_cautions(edge, bundle):
    t = edge
    load(t, bundle)
    seen = fly(t, 8)
    assert edge_call(t, "incursions")["airspace_watched"] == expected_watched(bundle) > 0
    assert seen, "the scenario has aircraft heading into DFW class airspace"
    for i in seen:
        assert i["within_s"] in (30, 60, 120)
        assert 0.5 <= i["probability"] <= 1.0
        assert i["airspace"].rsplit("-", 1)[1] in ("B", "C", "D")
    lines = mine(panel(t), "may enter Class")
    assert lines, "every new incursion vector is on the alert board"
    assert all(line["tier"] == "CAUTION" for line in lines)
    pairs = {(i["track_id"], i["airspace"]) for i in seen}
    assert sum(line["count"] for line in lines) == len(pairs), "one alert per track and airspace"


def test_without_airspace_nothing_is_watched_and_nothing_is_raised(edge):
    t = edge
    fly(t, 4)
    r = edge_call(t, "incursions")
    assert r == {"incursions": [], "airspace_watched": 0}
    assert mine(panel(t), "may enter Class") == []
