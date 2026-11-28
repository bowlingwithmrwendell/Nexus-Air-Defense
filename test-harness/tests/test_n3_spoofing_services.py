"""N-3 (#205): spoofed or faulty sensor data is flagged at the real edge service (TC-G-06).

Synthetic traffic only (G-2 R-3): the edge's built-in scenario, with one aircraft's ADS-B
shifted the way a spoofer would shift it (`ingest_spoof`). TC-G-06 is a hybrid case: these
tests are its harness part; an operator still signs off on the console.
"""
from __future__ import annotations

import math

import pytest

from nexus_harness.services import ServicesTarget
from nexus_harness.target import Unsupported

SEED, COUNT = 13, 4
STEP_MS = 700


@pytest.fixture
def svc():
    try:
        t = ServicesTarget()
    except Unsupported as exc:
        pytest.skip(f"services not built for the harness: {exc}")
    if "tracking" not in t.capabilities("nexus-edge"):
        t.close()
        pytest.skip("edge build without tracking")
    yield t
    t.close()


def feed(svc, scans):
    """Scans close to real time on the edge clock (one scenario second every 0.7 s), so the
    tracker sees believable motion and no sensor goes quiet (silent after 1 s, N-1)."""
    for k in scans:
        assert svc.ingest_scenario(seed=SEED, count=COUNT, t_s=float(k))["refused_blocks"] == 0
        svc.wait(STEP_MS)


def spoof(svc, index, t_s, **offset):
    r = svc.ingest_spoof(seed=SEED, count=COUNT, index=index, t_s=t_s, **offset)
    svc.wait(20)  # lets the harness collect the edge's events
    return r


def nm_between(a: dict, b: dict) -> float:
    ka, kb = a["kinematics"], b["kinematics"]
    dlat = math.radians(kb["latitude_deg"] - ka["latitude_deg"])
    dlon = math.radians(kb["longitude_deg"] - ka["longitude_deg"]) * math.cos(math.radians(ka["latitude_deg"]))
    return math.hypot(dlat, dlon) * 3440.065


def test_spoofed_adsb_is_flagged_logged_alerted_and_not_used(svc):
    feed(svc, range(4))
    tracks_before = svc.track_info()["count"]
    assert tracks_before == COUNT
    t0 = svc.now
    r = spoof(svc, 0, 4.0, d_north=5.0)
    assert r["accepted"] == 1

    flags = [e.data for e in svc.log.select("track_flagged", after=t0)]
    assert len(flags) == 1, flags
    f = flags[0]
    assert f["sensor"] == "0/2" and f["sensor_kind"] == "ADS_B"
    assert f["reason"] == "DISAGREES_WITH_RADAR", f
    assert 4.5 < f["distance_nm"] < 5.5
    assert f["track_id"].endswith(f"T{f['track']:05d}")

    alerts = [a.data for a in svc.log.select("alert", after=t0) if f["track_id"] in a.data["message"]]
    assert len(alerts) == 1 and alerts[0]["level"] == "CAUTION", alerts
    assert "no automatic action" in alerts[0]["message"]

    info = svc.track_info()
    assert info["count"] == tracks_before, "no track created, split or dropped"
    assert info["flagged"] == 1
    tel = svc.track_telemetry(f["track"])["telemetry"]
    assert tel["sensor_fusion"]["confidence_score"] <= 0.5, "confidence dropped"


def test_the_track_stays_on_the_real_aircraft(svc):
    feed(svc, range(4))
    t0 = svc.now
    spoof(svc, 1, 4.0, d_east=-8.0)
    track = svc.log.select("track_flagged", after=t0)[0].data["track"]
    after_spoof = svc.track_telemetry(track)["telemetry"]
    assert svc.ingest_scenario(seed=SEED, count=COUNT, t_s=4.0)["refused_blocks"] == 0
    real = svc.track_telemetry(track)["telemetry"]  # after the real reports for the same moment
    assert nm_between(after_spoof, real) < 0.5, "the spoofed report did not pull the track 8 NM"


def test_a_spoofer_cannot_flood_the_operator_but_every_report_is_logged(svc):
    feed(svc, range(4))
    t0 = svc.now
    for k in range(6):
        spoof(svc, 2, 4.0 + k * 0.02, d_north=-6.0)
    flags = svc.log.select("track_flagged", after=t0)
    assert len(flags) == 6, "every spoofed report logged"
    track_id = flags[0].data["track_id"]
    alerts = [a for a in svc.log.select("alert", after=t0) if track_id in a.data["message"]]
    assert len(alerts) == 1, "one Caution per track per 30 s"


def test_nothing_automatic_happens_on_flagged_data(svc):
    feed(svc, range(4))
    t0 = svc.now
    for k in range(3):
        # Real traffic keeps flowing alongside the spoofer, as it would in the field.
        assert svc.ingest_scenario(seed=SEED, count=COUNT, t_s=4.0 + k)["refused_blocks"] == 0
        spoof(svc, 3, 4.0 + k, d_east=12.0)
        svc.wait(STEP_MS)
    kinds = {e.kind for e in svc.log.select(after=t0)}
    # Flags and their one alert only: no containment, isolation, session or track change.
    assert kinds <= {"track_flagged", "alert"}, kinds
    assert svc.track_info()["count"] == COUNT
    assert svc.edge_status != "ISOLATED"


def test_real_traffic_raises_no_flags(svc):
    t0 = svc.now
    feed(svc, range(10))
    assert svc.log.select("track_flagged", after=t0) == []
    assert svc.track_info()["flagged"] == 0
