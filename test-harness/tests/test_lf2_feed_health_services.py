"""LF-2 (#301): sensor feed health — rate, gaps and delay; late or thin raises one Caution.

Services target only: the real edge takes the seeded scenario over UDP (LF-1) from two bound
sensor sockets. Synthetic traffic only (G-2 R-3). Harness builds stamp a report's delay against
the edge clock (the scenario's time of day is the edge's seconds since start), so "late" is a
scenario sent with an older time than the edge's now. Thresholds are shortened for the test
(warm-up 3 s) and otherwise the defaults (late over 2 s, thin under half the baseline).
"""
from __future__ import annotations

import time

import pytest

from test_lf1_live_feeds_services import ADSB, RADAR, Sensor, call, edge  # noqa: F401  (fixture)

SEED, COUNT = 41, 12


@pytest.fixture
def site(edge):  # noqa: F811
    if "feed_health" not in edge.capabilities("nexus-edge"):
        pytest.skip("edge built without LF-2")
    port = call(edge, "feed_listen")["port"]
    radar, adsb = Sensor(), Sensor()
    call(edge, "feed_bind", sac=RADAR[0], sic=RADAR[1], source=radar.source)
    call(edge, "feed_bind", sac=ADSB[0], sic=ADSB[1], source=adsb.source)
    call(edge, "feed_health_start", warmup_ms=3_000, baseline_ms=60_000)
    yield edge, port, radar, adsb
    radar.close()
    adsb.close()
    call(edge, "feed_stop")


def play(t, port, radar, adsb, seconds: float, lag_s: float = 0.0, count: int = COUNT,
         adsb_too: bool = True) -> None:
    """Plays the scenario at 10 Hz for `seconds`, stamped `lag_s` behind the edge clock."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        now_s = t.now / 1000.0
        b = call(t, "scenario_blocks", seed=SEED, count=count, t_s=max(0.0, now_s - lag_s))
        for x in b["radar"]:
            radar.send(port, bytes.fromhex(x))
        if adsb_too:
            for x in b["adsb"]:
                adsb.send(port, bytes.fromhex(x))
        time.sleep(0.1)


def events(t, kind: str, after: int) -> list[dict]:
    return [e.data for e in t.log.select(kind, after=after)]


def cautions(t, after: int, sensor: str) -> list[dict]:
    return [a for a in events(t, "alert", after)
            if a["level"] == "CAUTION" and f"sensor feed {sensor}" in a["message"]]


def test_healthy_feeds_are_reported_ok_with_no_alert(site):
    t, port, radar, adsb = site
    t0 = t.now
    play(t, port, radar, adsb, 5.0)
    t.wait(1_200)
    feeds = {f["sensor"]: f for f in call(t, "feed_health")}
    assert set(feeds) == {"0/1", "0/2"}, feeds
    assert all(f["status"] == "OK" for f in feeds.values()), feeds
    assert all(f["delay_ms"] is not None and f["delay_ms"] < 2_000 for f in feeds.values())
    assert events(t, "feed_degraded", t0) == []
    assert cautions(t, t0, "0/1") == [] and cautions(t, t0, "0/2") == []


def test_a_late_feed_raises_one_caution_and_its_return_is_logged(site):
    t, port, radar, adsb = site
    t0 = t.now
    play(t, port, radar, adsb, 4.0)
    play(t, port, radar, adsb, 13.0, lag_s=4.0)        # a full window 4 s behind
    t.wait(1_200)
    late = [e for e in events(t, "feed_degraded", t0) if e["problem"] == "FEED_LATE"]
    assert {e["sensor"] for e in late} == {"0/1", "0/2"}, late
    for s in ("0/1", "0/2"):
        c = cautions(t, t0, s)
        assert len(c) == 1, f"one Caution for {s}, not one per check: {c}"
        assert "late" in c[0]["message"] and "s behind" in c[0]["message"]
    frame = {f["sensor"]: f for f in call(t, "feed_health")}
    assert frame["0/1"]["status"] == "FEED_LATE"
    t1 = t.now
    play(t, port, radar, adsb, 13.0)                   # back on time
    t.wait(1_200)
    back = [e for e in events(t, "feed_restored", t1) if e["problem"] == "FEED_LATE"]
    assert {e["sensor"] for e in back} == {"0/1", "0/2"}, back
    assert cautions(t, t1, "0/1") == [], "the return is logged, not alerted"
    assert {f["sensor"]: f["status"] for f in call(t, "feed_health")} == {"0/1": "OK", "0/2": "OK"}


def test_a_thin_feed_raises_one_caution_and_its_return_is_logged(site):
    t, port, radar, adsb = site
    t0 = t.now
    play(t, port, radar, adsb, 13.0, count=COUNT)        # baseline: 12 aircraft
    play(t, port, radar, adsb, 13.0, count=3)            # a quarter of the reports
    t.wait(1_200)
    thin = [e for e in events(t, "feed_degraded", t0) if e["problem"] == "FEED_THIN"]
    assert {e["sensor"] for e in thin} == {"0/1", "0/2"}, thin
    assert all(e["reports_per_s"] < e["baseline_per_s"] * 0.5 for e in thin)
    assert len(cautions(t, t0, "0/1")) == 1
    t1 = t.now
    play(t, port, radar, adsb, 13.0, count=COUNT)
    t.wait(1_200)
    back = [e for e in events(t, "feed_restored", t1) if e["problem"] == "FEED_THIN"]
    assert {e["sensor"] for e in back} == {"0/1", "0/2"}, back


def test_feed_health_reaches_the_console_frame(site):
    t, port, radar, adsb = site
    play(t, port, radar, adsb, 2.0)
    t.wait(300)
    frame = t.services["nexus-edge"].call("display_frame")
    feeds = {f["sensor"]: f["status"] for f in frame["feeds"]}
    assert feeds == {"0/1": "OK", "0/2": "OK"}, frame.get("feeds")
