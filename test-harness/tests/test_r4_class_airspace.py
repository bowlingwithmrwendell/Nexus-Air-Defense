"""R-4 (#131): Class B, C and D airspace from the real FAA NASR class airspace shapefile.

Runs `nasr-bundle --airspace` on the real 2026-10-29 cycle (`data/nasr/2026-10-29`): the real
APT_BASE.csv and CLS_ARSP.csv, and the Class B, C and D records of the real `Class_Airspace`
shapefile around the harness edge site (byte-for-byte extract; SOURCE.md). Checks the bundle
against `aero.reference.v1`, and every volume against an independent reading of the shapefile
written here in Python. Then damages copies of the real files and checks each problem is named
by record and no bundle is written. Last, the real bundle goes to the real edge under the R-3
rules: signed, checked, and refused whole if its airspace is broken.
"""
from __future__ import annotations

import gzip
import hashlib
import json
import math
import os
import struct
import subprocess

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from nexus_harness import schemas
from test_r1_aero_reference import CYCLE_DIR as CYCLE_1001, REPO_ROOT, _tool

DATA = REPO_ROOT / "test-harness" / "data" / "nasr" / "2026-10-29"
SHA = {  # SOURCE.md
    "APT_BASE.csv": "f1cfd7308f878a8385c3fc741b022c013ffef526414f1b8336d3834eed92ac22",
    "CLS_ARSP.csv": "748b9bff0842e0fa6f929b17948369c0016d7868233baa8c2b5baced60ae65ec",
    "Class_Airspace.shp": "5386a2a89d9940003801dd3485df72a04ed6e28d3360faa5f7d106b37e7a0a6f",
    "Class_Airspace.dbf": "990fc2db9f57e0bcfc642339fb9c7c42e7df4e7a4267f2276b2a29c076a0f6b6",
}
TOL_M = 1.0                # airspace::SIMPLIFY_TOLERANCE_M
ROUND_M = 0.012            # 7 decimals: at most 1.1 cm
KDFW = (-97.03769444, 32.89680556)


def _unpack(work):
    paths = {}
    for name, gz in [("APT_BASE.csv", "APT_BASE.csv.gz"), ("CLS_ARSP.csv", "CLS_ARSP.csv.gz"),
                     ("Class_Airspace.shp", "Class_Airspace_DFW.shp.gz"),
                     ("Class_Airspace.dbf", "Class_Airspace_DFW.dbf.gz")]:
        data = gzip.decompress((DATA / gz).read_bytes())
        assert hashlib.sha256(data).hexdigest() == SHA[name], f"{name} differs from SOURCE.md"
        (work / name).write_bytes(data)
        paths[name] = work / name
    return paths


def _bundle(apt, shp, cls, out):
    return subprocess.run([str(_tool()), str(apt), str(out), "--airspace", str(shp), str(cls)],
                          capture_output=True, text=True, timeout=180)


@pytest.fixture(scope="module")
def files(tmp_path_factory):
    return _unpack(tmp_path_factory.mktemp("r4"))


@pytest.fixture(scope="module")
def run(files, tmp_path_factory):
    out = tmp_path_factory.mktemp("r4out") / "bundle.json"
    r = _bundle(files["APT_BASE.csv"], files["Class_Airspace.shp"], files["CLS_ARSP.csv"], out)
    assert r.returncode == 0, r.stderr
    return json.loads(out.read_text()), r.stdout


# ---- an independent reading of the shapefile ------------------------------------------------

def read_dbf(data: bytes) -> list[dict]:
    n, hl, rl = struct.unpack("<IHH", data[4:12])
    fields, at = [], 32
    while data[at] != 0x0D:
        fields.append((data[at:at + 11].split(b"\0")[0].decode(), data[at + 16]))
        at += 32
    rows = []
    for i in range(n):
        r, o, row = data[hl + i * rl: hl + (i + 1) * rl], 1, {}
        for name, length in fields:
            row[name] = r[o:o + length].decode("latin-1").strip()
            o += length
        rows.append(row)
    return rows


def read_shp(data: bytes) -> list[list[list[tuple[float, float]]]]:
    shapes, at = [], 100
    while at < len(data):
        _, clen = struct.unpack(">II", data[at:at + 8])
        body = data[at + 8: at + 8 + clen * 2]
        at += 8 + clen * 2
        nparts, npts = struct.unpack("<II", body[36:44])
        starts = list(struct.unpack(f"<{nparts}I", body[44:44 + 4 * nparts])) + [npts]
        p0 = 44 + 4 * nparts
        pts = [struct.unpack("<2d", body[p0 + 16 * k: p0 + 16 * k + 16]) for k in range(npts)]
        shapes.append([pts[a:b] for a, b in zip(starts, starts[1:])])
    return shapes


def meters(p, q, lat0):
    kx = 111_320.0 * math.cos(math.radians(lat0))
    return (p[0] - q[0]) * kx, (p[1] - q[1]) * 111_132.0


def seg_dist(p, a, b, lat0):
    (px, py), (bx, by) = meters(p, a, lat0), meters(b, a, lat0)
    L2 = bx * bx + by * by
    t = 0.0 if L2 == 0 else max(0.0, min(1.0, (px * bx + py * by) / L2))
    return math.hypot(px - t * bx, py - t * by)


def contains(ring, pt) -> bool:
    inside = False
    for (x1, y1), (x2, y2) in zip(ring, ring[1:]):
        if (y1 > pt[1]) != (y2 > pt[1]) and pt[0] < x1 + (pt[1] - y1) * (x2 - x1) / (y2 - y1):
            inside = not inside
    return inside


def limit(row, side):
    return {"ft": int(row[f"{side}_VAL"]), "reference": row[f"{side}_CODE"],
            "inclusive": row[f"{side}_DESC"] in ("", "TI")}


# ---- tests ------------------------------------------------------------------------------------

def test_the_real_cycle_builds_a_valid_bundle_with_its_sources(run):
    b, stdout = run
    assert schemas.errors("aero.reference.v1", b) == []
    assert b["cycle_effective"] == "2026-10-29" and b["record_count"] == 19_434
    src = b["airspace_source"]
    assert (src["sha256"], src["dbf_sha256"], src["cycle_file_sha256"]) == (
        SHA["Class_Airspace.shp"], SHA["Class_Airspace.dbf"], SHA["CLS_ARSP.csv"])
    assert src["licence"] == "Public domain (FAA digital products)" and src["datum"] == "NAD83"
    assert (src["records_read"], src["points_read"]) == (48, 134_405)
    assert b["airspace_count"] == len(b["airspace"]) == 48
    assert "problems                         0" in stdout


def test_every_volume_matches_an_independent_reading(run, files):
    b, _ = run
    rows = read_dbf(files["Class_Airspace.dbf"].read_bytes())
    shapes = read_shp(files["Class_Airspace.shp"].read_bytes())
    by_rec = {a["source_record"]: a for a in b["airspace"]}
    assert sorted(by_rec) == list(range(1, len(rows) + 1)), "every record is carried"
    worst = 0.0
    for n, (row, parts) in enumerate(zip(rows, shapes), start=1):
        a = by_rec[n]
        assert a["class"] == row["CLASS"] and row["LOCAL_TYPE"] == f"CLASS_{row['CLASS']}"
        assert a["ident"] == (row["IDENT"] or None) and a["name"] == row["NAME"]
        assert a["floor"] == limit(row, "LOWER") and a["ceiling"] == limit(row, "UPPER")
        assert a["sector"] == (row["SECTOR"] or None)
        assert a["exclusion"] == (row["EXCLUSION"] == "1")
        assert a["source_points"] == sum(len(p) for p in parts)
        assert len(a["rings"]) == len(parts)
        for ring, part in zip(a["rings"], parts):
            area = sum(p[0] * q[1] - q[0] * p[1] for p, q in zip(part, part[1:]))
            assert ring["hole"] == (area > 0), "clockwise is outer, as the shapefile says"
            stored = ring["points"]
            assert stored[0] == stored[-1]
            # Stored points are published points, in order (rounded); every published vertex
            # lies within the tolerance of the stored segment that spans it.
            rounded = [[round(x, 7), round(y, 7)] for x, y in part]
            idx, k = [], 0
            for s in stored:
                while rounded[k] != s:
                    k += 1
                idx.append(k)
            assert idx[0] == 0 and idx[-1] == len(part) - 1
            lat0 = sum(p[1] for p in part) / len(part)
            for i, j in zip(idx, idx[1:]):
                for v in part[i + 1:j]:
                    worst = max(worst, seg_dist(v, stored[idx.index(i)], stored[idx.index(j)], lat0))
    assert worst <= TOL_M + ROUND_M, f"a published vertex is {worst:.3f} m from the stored ring"


def test_known_volumes(run):
    b, _ = run
    vols = b["airspace"]
    dfw = [a for a in vols if a["ident"] == "DFW" and a["class"] == "B"]
    over = [a for a in dfw if contains(a["rings"][0]["points"], KDFW)]
    surface = [a for a in over if a["floor"]["reference"] == "SFC"]
    assert len(surface) == 1, "KDFW lies in exactly one Dallas Class B surface area"
    assert surface[0]["sector"] == "AREA A"
    assert surface[0]["floor"] == {"ft": 0, "reference": "SFC", "inclusive": True}
    assert surface[0]["ceiling"] == {"ft": 11000, "reference": "MSL", "inclusive": True}
    # The FAA's polygons overlap (an upper shelf is drawn as a full ring): both are kept.
    assert {a["sector"] for a in over} == {"AREA A", "AREA J"}
    gky = [a for a in vols if a["ident"] == "GKY"]
    assert len(gky) == 1 and gky[0]["class"] == "D"
    assert gky[0]["ceiling"] == {"ft": 2000, "reference": "MSL", "inclusive": False}, \
        "Arlington: up to but not including 2,000 ft MSL (TNI), under the Class B shelf"


def test_disagreements_with_cls_arsp_are_listed_not_hidden(run):
    _, stdout = run
    # DAL sits under the Dallas Class B, which the FAA files under DFW: listed for a person.
    assert "DAL: CLS_ARSP says class B, no polygon filed under it" in stdout


def _damage_ring_end(shp: bytes, record: int) -> bytes:
    """Moves the last point of the record's first ring, so the ring no longer closes."""
    at, n = 100, 0
    out = bytearray(shp)
    while at < len(shp):
        _, clen = struct.unpack(">II", shp[at:at + 8])
        n += 1
        if n == record:
            body = at + 8
            nparts, npts = struct.unpack("<II", shp[body + 36: body + 44])
            starts = list(struct.unpack(f"<{nparts}I", shp[body + 44: body + 44 + 4 * nparts])) + [npts]
            last = body + 44 + 4 * nparts + 16 * (starts[1] - 1)
            x = struct.unpack("<d", shp[last:last + 8])[0]
            out[last:last + 8] = struct.pack("<d", x + 0.001)
            return bytes(out)
        at += 8 + clen * 2
    raise AssertionError("no such record")


def test_a_damaged_real_file_is_reported_by_record_and_builds_nothing(files, tmp_path):
    shp = tmp_path / "Class_Airspace.shp"
    shp.write_bytes(_damage_ring_end(files["Class_Airspace.shp"].read_bytes(), 7))
    (tmp_path / "Class_Airspace.dbf").write_bytes(files["Class_Airspace.dbf"].read_bytes())
    out = tmp_path / "bundle.json"
    r = _bundle(files["APT_BASE.csv"], shp, files["CLS_ARSP.csv"], out)
    assert r.returncode == 1, r.stdout
    assert "airspace record 7 (" in r.stderr and "ring 1: not closed" in r.stderr
    assert "no bundle written" in r.stderr
    assert not out.exists() and not (tmp_path / "bundle.json.partial").exists()

    cut = tmp_path / "cut" / "Class_Airspace.shp"
    cut.parent.mkdir()
    cut.write_bytes(files["Class_Airspace.shp"].read_bytes()[:-100])
    (cut.parent / "Class_Airspace.dbf").write_bytes(files["Class_Airspace.dbf"].read_bytes())
    r = _bundle(files["APT_BASE.csv"], cut, files["CLS_ARSP.csv"], out)
    assert r.returncode == 2 and "cut short" in r.stderr and not out.exists()


def test_airspace_from_another_cycle_builds_nothing(files, tmp_path):
    apt = tmp_path / "APT_BASE.csv"
    apt.write_bytes(gzip.decompress((CYCLE_1001 / "APT_BASE.csv.gz").read_bytes()))
    out = tmp_path / "bundle.json"
    r = _bundle(apt, files["Class_Airspace.shp"], files["CLS_ARSP.csv"], out)
    assert r.returncode == 1
    assert "CLS_ARSP.csv is cycle 2026-10-29, the register is cycle 2026-10-01" in r.stderr
    assert not out.exists()


# ---- the real bundle at the real edge (R-3 rules) ---------------------------------------------

@pytest.fixture
def edge(tmp_path):
    from nexus_harness.pki import make_test_pki
    from nexus_harness.services import ServicesTarget
    from nexus_harness.target import Unsupported
    try:
        pki = make_test_pki(tmp_path / "pki")
        t = ServicesTarget(edge_env=ServicesTarget.console_env(pki))
    except Unsupported as exc:
        if os.environ.get("NEXUS_REQUIRE_BINARIES") == "1":
            pytest.fail(f"R-4 needs the services and the test PKI tool: {exc}")
        pytest.skip(f"R-4 needs the services and the test PKI tool: {exc}")
    if "aero_reference" not in t.capabilities("nexus-edge"):
        t.close()
        pytest.skip("edge built without aerodrome data")
    try:
        yield t
    finally:
        t.close()


def test_the_real_airspace_bundle_reaches_the_edge_and_a_broken_one_is_refused(edge, run):
    from test_r3_aero_services import day, seal
    t = edge
    b = json.loads(json.dumps(run[0]))
    b["cycle_effective"], b["cycle_expires"] = day(0), day(28)  # current, so the edge takes it
    key = ec.generate_private_key(ec.SECP256R1())
    t.aero_key(key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))

    broken = json.loads(json.dumps(b))
    broken["cycle_effective"], broken["cycle_expires"] = day(1), day(29)
    broken["airspace"][0]["rings"][0]["points"][-1][0] += 0.001       # unclosed
    assert t.aero_push(seal(key, json.dumps(broken).encode())) == {
        "applied": False, "refusal": "AERO_BUNDLE_CONTENT_INVALID"}

    assert t.aero_push(seal(key, json.dumps(b).encode())) == {"applied": True, "cycle": day(0)}

    swapped = json.loads(json.dumps(b))
    swapped["cycle_effective"], swapped["cycle_expires"] = day(1), day(29)
    swapped["airspace_count"] = 47
    assert t.aero_push(seal(key, json.dumps(swapped).encode()))["refusal"] == \
        "AERO_BUNDLE_CONTENT_INVALID"
    assert t.aero_status()["cycle_effective"] == day(0), "the last good copy is kept"
