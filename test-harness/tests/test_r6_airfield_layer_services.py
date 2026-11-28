"""R-6 (#133): airfields on the console's map layer, and "near KDFW" on track labels.

Services target only, over the console's mTLS feed. The register is the real one: the FAA NASR
2026-10-01 cycle with OurAirports IATA labels (R-1, R-5), built by `nasr-bundle --iata`. The
cycle dates are moved to today and the bundle is signed with a throwaway key standing in for
the import key (R-2/R-3 test the real dates and signing), so the edge accepts it as current.
Traffic is the edge's own synthetic scenario around the site near KDFW (G-2 R-3).

Everything on the layer and every "near" label is checked against an independent computation
here in Python from the same bundle.
"""
from __future__ import annotations

import gzip
import json
import math
import subprocess
import time

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from nexus_harness import schemas
from test_c2_console_services import connect, edge, picture  # noqa: F401  (fixture)
from test_r1_aero_reference import CYCLE_DIR, _tool
from test_r3_aero_services import day, seal
from test_r5_iata_labels import OA

SITE = (32.9, -97.04)          # the harness edge's site (services/edge link::SITE)
LAYER_NM, NEAR_NM = 60.0, 10.0
NM_PER_RAD = 3440.065


@pytest.fixture(scope="module")
def register(tmp_path_factory) -> dict:
    work = tmp_path_factory.mktemp("r6")
    apt, oa, out = work / "APT_BASE.csv", work / "airports.csv", work / "bundle.json"
    apt.write_bytes(gzip.decompress((CYCLE_DIR / "APT_BASE.csv.gz").read_bytes()))
    oa.write_bytes(gzip.decompress(OA.read_bytes()))
    r = subprocess.run([str(_tool()), str(apt), str(out), "--iata", str(oa)],
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    b = json.loads(out.read_text())
    b["cycle_effective"], b["cycle_expires"] = day(0), day(28)
    assert schemas.errors("aero.reference.v1", b) == []
    return b


def range_bearing(lat1, lon1, lat2, lon2):
    """Great-circle range (NM) and initial bearing (deg), as the edge's geo module."""
    p1, p2, dl = math.radians(lat1), math.radians(lat2), math.radians(lon2 - lon1)
    a = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    r = 2 * math.asin(math.sqrt(a)) * NM_PER_RAD
    b = math.degrees(math.atan2(math.sin(dl) * math.cos(p2),
                                math.cos(p1) * math.sin(p2) - math.sin(p1) * math.cos(p2) * math.cos(dl)))
    return r, b % 360


def expected_layer(b: dict) -> dict[str, dict]:
    out = {}
    for rec in b["records"]:
        if rec["facility_type"] != "AIRPORT" or rec["status"] != "OPERATIONAL":
            continue
        if not (rec["ownership"] == "PUBLIC" or rec["military"]):
            continue
        r, brg = range_bearing(*SITE, rec["latitude_deg"], rec["longitude_deg"])
        if r <= LAYER_NM:
            out[rec["icao"] or rec["lid"]] = {**rec, "e": r * math.sin(math.radians(brg)),
                                               "n": r * math.cos(math.radians(brg))}
    return out


def loaded(t, pki, b) -> dict:
    key = ec.generate_private_key(ec.SECP256R1())
    t.aero_key(key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))
    assert t.aero_push(seal(key, json.dumps(b).encode()))["applied"] is True
    conn = connect(t, pki)
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        f = picture(conn)
        if f["airfields"]:
            return f
        time.sleep(0.05)
    raise AssertionError("no airfields reached the console")


def test_the_map_layer_holds_exactly_the_expected_airfields(edge, register):  # noqa: F811
    t, pki = edge
    f = loaded(t, pki, register)
    want = expected_layer(register)
    got = {a["id"]: a for a in f["airfields"]}
    assert set(got) == set(want), (set(got) ^ set(want))
    assert {"KDFW", "KDAL", "KAFW", "KFTW", "KNFW"} <= set(got)
    for k, a in got.items():
        w = want[k]
        assert a["lid"] == w["lid"] and a["iata"] == w["iata_label"] and a["military"] == w["military"]
        assert abs(a["e"] - w["e"]) < 0.01 and abs(a["n"] - w["n"]) < 0.01, k
    assert got["KDFW"]["iata"] == "DFW" and got["KNFW"]["military"] is True
    # Private strips and heliports stay off the scope.
    lids = {a["lid"] for a in got.values()}
    assert not any(r["lid"] in lids for r in register["records"]
                   if r["facility_type"] == "HELIPORT" or (r["ownership"] == "PRIVATE" and not r["military"]))


def test_each_track_is_labelled_with_the_nearest_airfield_within_ten_nm(edge, register):  # noqa: F811
    t, pki = edge
    f = loaded(t, pki, register)
    for k in range(3):
        assert t.ingest_scenario(seed=21, count=40, t_s=float(k))["refused_blocks"] == 0
    t.wait(150)
    f = picture(connect(t, pki))
    assert len(f["tracks"]) == 40
    fields = f["airfields"]
    labelled = 0
    for tr in f["tracks"]:
        dist = sorted((math.hypot(a["e"] - tr["e"], a["n"] - tr["n"]), a["id"]) for a in fields)
        want = dist[0][1] if dist and dist[0][0] <= NEAR_NM else None
        if dist and abs(dist[0][0] - NEAR_NM) < 0.05:
            continue                                   # on the 10 NM line: too close to call here
        assert tr["near"] == want, (tr["id"], tr["near"], dist[:2])
        labelled += tr["near"] is not None
    assert 0 < labelled < 40, "some tracks near an airfield, some not: the scenario covers both"


def test_the_track_message_does_not_change(edge, register):  # noqa: F811
    t, pki = edge
    loaded(t, pki, register)
    t.ingest_scenario(seed=21, count=5, t_s=0.0)
    tid = sorted(int(i) for i in t.track_ids())[0]
    msg = t.track_telemetry(tid)["telemetry"]
    assert "near" not in json.dumps(msg) and "iata" not in json.dumps(msg)
    assert schemas.errors("telemetry.track.v2", dict(msg, signature_hmac="0" * 96)) == []


def test_no_register_no_layer(edge):  # noqa: F811
    t, pki = edge
    t.ingest_scenario(seed=21, count=5, t_s=0.0)
    t.wait(100)
    f = picture(connect(t, pki))
    assert f["airfields"] == [] and all(tr["near"] is None for tr in f["tracks"])


def test_a_new_cycle_redraws_the_layer(edge, register):  # noqa: F811
    t, pki = edge
    key = ec.generate_private_key(ec.SECP256R1())
    t.aero_key(key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))
    assert t.aero_push(seal(key, json.dumps(register).encode()))["applied"] is True
    conn = connect(t, pki)
    deadline = time.monotonic() + 2
    while not any(a["id"] == "KDAL" for a in picture(conn)["airfields"]):
        assert time.monotonic() < deadline, "first cycle never drawn"
        time.sleep(0.05)
    # Next cycle: Love Field closed (synthetic change to the real register). The layer follows.
    nxt = dict(register, cycle_effective=day(1), cycle_expires=day(29))
    nxt["records"] = [dict(r, status="CLOSED_INDEFINITELY") if r["lid"] == "DAL" else r
                      for r in register["records"]]
    assert t.aero_push(seal(key, json.dumps(nxt).encode()))["applied"] is True
    deadline = time.monotonic() + 2
    while any(a["id"] == "KDAL" for a in picture(conn)["airfields"]):
        assert time.monotonic() < deadline, "the layer kept a field the new cycle closed"
        time.sleep(0.05)
    assert any(a["id"] == "KDFW" for a in picture(conn)["airfields"])
