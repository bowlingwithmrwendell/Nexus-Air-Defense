"""N-2 (#204): Kalman tracking at the real edge service (services target only).

Synthetic traffic only (G-2 R-3): the edge's built-in scenario. `track_telemetry` returns the
message unsigned, for inspection; the signed, encrypted message is N-4's `seal_track`
(test_n4_track_link_services.py). These checks cover everything else in the message.
"""
from __future__ import annotations

import re

import pytest

from nexus_harness import schemas
from nexus_harness.services import ServicesTarget
from nexus_harness.target import Unsupported

UUID7 = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
# Stands in for the N-4 signature only so the rest of the message can be schema-checked.
NOT_A_SIGNATURE = "0" * 96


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


def feed(svc, scans, count=30, seed=7):
    for k in scans:
        r = svc.ingest_scenario(seed=seed, count=count, t_s=float(k))
        assert r["refused_blocks"] == 0


def test_one_track_per_aircraft_within_50_ms(svc):
    feed(svc, range(5))
    assert svc.tracks == 30, "radar and ADS-B of each aircraft make one track"
    info = svc.track_info()
    assert info["update_max_us"] < 50_000, f"slowest update {info['update_max_us']} µs"


def test_track_message_is_telemetry_track_v3_with_nothing_invented(svc):
    feed(svc, range(3), count=5)
    tid = sorted(int(i) for i in svc.track_ids())[0]
    r = svc.track_telemetry(tid)
    assert r["unsigned"] is True and r["telemetry"]["signature_hmac"] is None, "no fake signature"
    msg = dict(r["telemetry"], signature_hmac=NOT_A_SIGNATURE)
    assert msg["schema_version"] == "3.0.0"
    assert schemas.errors("telemetry.track.v3", msg) == []
    assert UUID7.match(msg["event_id"])
    assert msg["edge_node_id"] == "EDGE-US-SW-04"
    # The scenario's aircraft send a squawk and pressure altitude, but no GPS height item yet.
    iff = msg["iff"]
    assert re.fullmatch(r"[0-7]{4}", iff["mode3a"])
    assert re.fullmatch(r"[0-9A-F]{6}", iff["mode_s_address"])
    # FD-2: every scenario aircraft sends a Mode C reply: the flight level as the transponder
    # sent it, within 100 ft of the I048/090 altitude. Its military aircraft (about one in three)
    # also send Modes 1 and 2 and a Mode 4 result; civil ones send none of the three (null).
    fl = msg["kinematics"]["altitude_baro_ft"] / 100
    assert isinstance(iff["mode_c_fl"], int) and abs(iff["mode_c_fl"] - fl) <= 0.5, (iff, fl)
    # FD-3: and a Mode 5 summary; civil ones send none of the four (null).
    military = [iff[f] is not None for f in ("mode1", "mode2", "mode4_result", "mode5_summary")]
    assert all(military) or not any(military), iff
    assert msg["kinematics"]["altitude_baro_ft"] is not None
    assert msg["kinematics"]["altitude_geo_ft"] is None


def test_fd2_military_iff_from_the_radar_reaches_the_track_message(svc):
    feed(svc, range(3))
    seen = 0
    for tid in sorted(int(i) for i in svc.track_ids()):
        msg = dict(svc.track_telemetry(tid)["telemetry"], signature_hmac=NOT_A_SIGNATURE)
        assert schemas.errors("telemetry.track.v3", msg) == []
        iff = msg["iff"]
        if iff["mode1"] is not None:
            seen += 1
            assert re.fullmatch(r"[0-7][0-3]", iff["mode1"]), iff
            assert re.fullmatch(r"[0-7]{4}", iff["mode2"]), iff
            assert iff["mode4_result"] in ("VALID", "INVALID", "NO_REPLY"), iff
            assert iff["mode5_summary"] in ("AUTHENTICATED", "NOT_AUTHENTICATED"), iff
        assert msg["classification"] == "UNKNOWN", "IFF never sets classification (SP-5 Q2)"
    assert 3 <= seen <= 20, f"about a third of 30 aircraft are military: {seen}"


def test_tracking_continues_through_a_cut(svc):
    # Short form of TC-4.1-04 (the 10-minute run belongs on staging): same tracks, still updating.
    feed(svc, range(3))
    ids = svc.track_ids()
    t0 = svc.now
    svc.cut_backhaul()
    svc.wait(300)
    assert svc.first_status("ISOLATED", after=t0) is not None
    before = svc.track_info()["updates"]
    feed(svc, range(3, 8))
    assert svc.edge_status == "ISOLATED"
    assert svc.track_ids() == ids, "the same tracks carry on while isolated"
    # Every isolated scan updated the tracks (found by a planted bug: ids alone don't show it).
    assert svc.track_info()["updates"] >= before + 5 * 30
    assert svc.track_info()["stale"] == 0, "none went stale: they kept updating"


def test_quiet_tracks_are_reported_stale(svc):
    feed(svc, range(1), count=5)
    fed = svc.now
    svc.wait(6_300)
    stale = svc.log.select("track_stale", after=fed)
    assert len(stale) == 5, stale
    assert svc.track_info()["stale"] == 5
