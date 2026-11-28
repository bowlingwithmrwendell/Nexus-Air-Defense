"""R-1 (#128, task #187): the aerodrome register against a real FAA NASR cycle.

Runs the Rust `nasr-bundle` tool on the real APT_BASE.csv of the 2026-10-01 cycle
(`test-harness/data/nasr/2026-10-01`), validates the bundle against `aero.reference.v1`,
and compares every record with an independent reading of the same file in Python.

The tool is built by `cargo build`. Locally the test skips if it is not built; the Rust CI
job sets NEXUS_REQUIRE_BINARIES=1, so there a missing tool fails instead of skipping.
"""
from __future__ import annotations

import csv
import gzip
import hashlib
import io
import json
import os
import subprocess
from pathlib import Path

import pytest

from nexus_harness import schemas

REPO_ROOT = Path(__file__).resolve().parents[2]
CYCLE_DIR = REPO_ROOT / "test-harness" / "data" / "nasr" / "2026-10-01"
APT_SHA256 = "799c7bcc78cda2fd360324858ca268b8ce1bc570d669a68fe7cdddf0d4bd8d16"
ROWS = 19_427

OWNERSHIP = {"PU": "PUBLIC", "PR": "PRIVATE", "MA": "AIR_FORCE", "MN": "NAVY", "MR": "ARMY", "CG": "COAST_GUARD"}
SITE = {"A": "AIRPORT", "B": "BALLOONPORT", "C": "SEAPLANE_BASE", "G": "GLIDERPORT", "H": "HELIPORT", "U": "ULTRALIGHT"}
STATUS = {"O": "OPERATIONAL", "CI": "CLOSED_INDEFINITELY", "CP": "CLOSED_PERMANENTLY"}


def _tool() -> Path:
    path = Path(os.environ.get("NEXUS_BIN_DIR", REPO_ROOT / "target" / "debug")) / "nasr-bundle"
    if not path.is_file():
        if os.environ.get("NEXUS_REQUIRE_BINARIES") == "1":
            pytest.fail(f"nasr-bundle not built at {path}")
        pytest.skip(f"nasr-bundle not built at {path} (cargo build -p nexus-aero-reference)")
    return path


@pytest.fixture(scope="module")
def apt_bytes() -> bytes:
    data = gzip.decompress((CYCLE_DIR / "APT_BASE.csv.gz").read_bytes())
    assert hashlib.sha256(data).hexdigest() == APT_SHA256, "test file differs from the one recorded in SOURCE.md"
    return data


@pytest.fixture(scope="module")
def built(apt_bytes, tmp_path_factory):
    tool = _tool()
    work = tmp_path_factory.mktemp("r1")
    src, out = work / "APT_BASE.csv", work / "aero.reference.v1.json"
    src.write_bytes(apt_bytes)
    run = subprocess.run([str(tool), str(src), str(out)], capture_output=True, text=True, timeout=120)
    assert run.returncode == 0, run.stderr
    return json.loads(out.read_text()), run.stdout


def _independent(apt_bytes: bytes) -> dict[str, dict]:
    """The same file read by Python's csv module, mapped by hand to the schema's terms."""
    out = {}
    for r in csv.DictReader(io.StringIO(apt_bytes.decode("ascii"), newline="")):
        out[r["ARPT_ID"]] = {
            "lid": r["ARPT_ID"],
            "icao": r["ICAO_ID"] or None,
            "name": r["ARPT_NAME"],
            "city": r["CITY"],
            "state": r["STATE_CODE"] or None,
            "country": r["COUNTRY_CODE"],
            "facility_type": SITE[r["SITE_TYPE_CODE"]],
            "ownership": OWNERSHIP[r["OWNERSHIP_TYPE_CODE"]],
            "military": r["OWNERSHIP_TYPE_CODE"] in ("MA", "MN", "MR", "CG"),
            "status": STATUS[r["ARPT_STATUS"]],
            "latitude_deg": float(r["LAT_DECIMAL"]),
            "longitude_deg": float(r["LONG_DECIMAL"]),
            "datum": "NAD83",
            "elevation_ft": float(r["ELEV"]),
            "iata_label": None,  # R-5: only with --iata
        }
    return out


def test_real_cycle_bundle_is_valid_and_complete(built):
    bundle, stdout = built
    assert schemas.errors("aero.reference.v1", bundle) == []
    assert bundle["record_count"] == len(bundle["records"]) == ROWS
    assert (bundle["cycle_effective"], bundle["cycle_expires"]) == ("2026-10-01", "2026-10-29")
    assert bundle["source"]["sha256"] == APT_SHA256
    assert "problems  0" in stdout


def test_every_record_matches_an_independent_reading(built, apt_bytes):
    bundle, _ = built
    want = _independent(apt_bytes)
    got = {r["lid"]: r for r in bundle["records"]}
    assert got.keys() == want.keys(), "every FAA identifier, no more, no fewer"
    diffs = [lid for lid in want if got[lid] != want[lid]]
    assert diffs == [], f"{len(diffs)} records differ, e.g. {diffs[:5]}"


@pytest.mark.parametrize(
    "lid, icao, name, ownership, lat, lon, elev",
    [
        ("DFW", "KDFW", "DALLAS-FORT WORTH INTL", "PUBLIC", 32.89723305, -97.03769472, 606.4),
        ("NFW", "KNFW", "FORT WORTH NAS JRB (CARSWELL FLD)", "NAVY", 32.76918611, -97.44153472, 650.0),
        ("TIK", "KTIK", "TINKER AFB", "AIR_FORCE", 35.41475, -97.38663888, 1290.6),
        ("0J0", None, "ABBEVILLE MUNI", "PUBLIC", 31.60172027, -85.23854472, 468.3),
    ],
)
def test_known_fields_spot_check(built, lid, icao, name, ownership, lat, lon, elev):
    rec = {r["lid"]: r for r in built[0]["records"]}[lid]
    assert (rec["icao"], rec["name"], rec["ownership"]) == (icao, name, ownership)
    assert (rec["latitude_deg"], rec["longitude_deg"], rec["elevation_ft"]) == (lat, lon, elev)
    assert rec["military"] == (ownership in ("AIR_FORCE", "NAVY", "ARMY", "COAST_GUARD"))


def test_real_file_with_damage_is_reported_by_line_and_builds_nothing(apt_bytes, tmp_path):
    """Damage two rows of the real file: no bundle, and both lines named."""
    tool = _tool()
    lines = apt_bytes.decode("ascii").splitlines(keepends=True)
    dfw = next(i for i, l in enumerate(lines) if '"DFW",' in l)
    fields = next(csv.reader([lines[dfw]]))
    header = next(csv.reader([lines[0]]))
    fields[header.index("LAT_DECIMAL")] = ""                 # missing position
    buf = io.StringIO()
    csv.writer(buf, quoting=csv.QUOTE_ALL, lineterminator="\r\n" if lines[dfw].endswith("\r\n") else "\n").writerow(fields)
    lines[dfw] = buf.getvalue()
    lines.append(lines[1])                                    # duplicate of the first aerodrome
    src, out = tmp_path / "APT_BASE.csv", tmp_path / "out.json"
    src.write_text("".join(lines))

    run = subprocess.run([str(tool), str(src), str(out)], capture_output=True, text=True, timeout=120)
    assert run.returncode == 1
    first_lid = next(csv.reader([lines[1]]))[header.index("ARPT_ID")]
    assert f"line {dfw + 1} (DFW): missing position" in run.stderr
    assert f"line {len(lines)} ({first_lid}): duplicate FAA identifier, first on line 2" in run.stderr
    assert "no bundle written" in run.stderr
    assert not out.exists() and not (tmp_path / "out.json.partial").exists()
