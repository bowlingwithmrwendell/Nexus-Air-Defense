"""N-1 (#203): radar and ADS-B input at the real edge service (services target only).

Synthetic traffic only (G-2 R-3): the edge's built-in scenario sets the ASTERIX SIM flag and
uses test aircraft addresses. Hand-built blocks are taken from the SP-2 vectors (ADR-007).
"""
from __future__ import annotations

import pytest

from nexus_harness.services import ServicesTarget
from nexus_harness.target import Unsupported

RADAR = (0, 1)
ADSB = (0, 2)
# SP-2 CAT021 hand vector with its SAC/SIC changed to 9/9: a sensor this edge does not know.
UNKNOWN_SENSOR = "150014cd10090900000080200000c00000abcdef"
# SP-2 CAT021 hand vector (SAC 0 / SIC 1): the radar's identity sending ADS-B.
WRONG_CATEGORY = "150014cd10000100000080200000c00000abcdef"


@pytest.fixture
def svc():
    try:
        t = ServicesTarget()
    except Unsupported as exc:
        pytest.skip(f"services not built for the harness: {exc}")
    if "sensor_ingest" not in t.capabilities("nexus-edge"):
        t.close()
        pytest.skip("edge build without sensor_ingest")
    yield t
    t.close()


def test_radar_and_adsb_reports_become_measurements(svc):
    r = svc.ingest_scenario(seed=5, count=30, t_s=0.0)
    assert r["refused_blocks"] == 0
    adsb = svc.ingest_counts(*ADSB)["sensor"]
    radar = svc.ingest_counts(*RADAR)["sensor"]
    assert adsb["reports"] == 30, "every aircraft from ADS-B"
    assert 0 < radar["reports"] <= 30, "every aircraft the radar can see"
    assert r["accepted"] == adsb["reports"] + radar["reports"]
    assert svc.ingest_counts(*ADSB)["measurements"] == r["accepted"]


def test_ingest_keeps_running_while_the_edge_is_isolated(svc):
    # Design Principle 3: seeing never stops.
    svc.ingest_scenario(seed=5, count=10, t_s=0.0)
    t0 = svc.now
    svc.cut_backhaul()
    svc.wait(300)
    assert svc.first_status("ISOLATED", after=t0) is not None
    before = svc.ingest_counts(*ADSB)["measurements"]
    for t in (1.0, 2.0, 3.0):
        r = svc.ingest_scenario(seed=5, count=10, t_s=t)
        assert r["refused_blocks"] == 0 and r["accepted"] > 0
    assert svc.edge_status == "ISOLATED"
    assert svc.ingest_counts(*ADSB)["measurements"] > before


def test_a_malformed_block_is_refused_counted_and_logged(svc):
    r = svc.ingest_hex("30000ef019c9070800400a00")  # SP-2 CAT048 vector cut short
    assert r == {"refused": "BAD_LENGTH"}
    svc.wait(20)
    ev = svc.log.first("ingest_refused")
    assert ev is not None and ev.data["reason"] == "BAD_LENGTH"
    assert svc.ingest_counts(*RADAR)["unattributed_refused"]["BAD_LENGTH"] == 1
    assert svc.ingest_counts(*RADAR)["measurements"] == 0, "nothing guessed from bad input"


def test_unknown_or_misusing_sensors_are_refused(svc):
    assert svc.ingest_hex(UNKNOWN_SENSOR) == {"refused": "UNKNOWN_SENSOR"}
    assert svc.ingest_hex(WRONG_CATEGORY) == {"refused": "WRONG_CATEGORY"}
    assert svc.ingest_counts(*RADAR)["sensor"]["refused"]["WRONG_CATEGORY"] == 1
    assert svc.ingest_counts(*RADAR)["measurements"] == 0


def test_a_silent_sensor_is_reported_within_one_second(svc):
    svc.ingest_scenario(seed=5, count=5, t_s=0.0)
    fed = svc.now
    svc.wait(1300)
    silent = [e for e in svc.log.select("sensor_silent", after=fed)]
    names = {e.data["name"] for e in silent}
    assert names == {"radar-a", "adsb-a"}, silent
    for e in silent:
        assert e.data["last_good_ms"] is not None
        assert e.t_ms - e.data["last_good_ms"] <= 1100, "reported within 1 s (+ one tick)"
    assert svc.ingest_counts(*RADAR)["silent"] is True
    # It comes back on the next good block.
    svc.ingest_scenario(seed=5, count=5, t_s=1.0)
    svc.wait(50)
    assert svc.log.first("sensor_resumed", after=fed) is not None
