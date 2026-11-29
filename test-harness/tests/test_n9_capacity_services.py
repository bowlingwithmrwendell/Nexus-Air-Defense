"""SC-1 (#309), from N-9 (#211): 750 tracks per edge, ten edges for the 7,500 maximum
(TC-S-01, TC-S-04, TC-S-05; blueprint 3.4 as revised for Sprint 7).

N-9 proved 5,000 tracks on one edge; SC-1 rates each edge for 750 and runs ten edges side by side,
one process each, so the work is spread across the machine's cores. Headroom above 750 is
measured and recorded, not assumed.

Services target, **release build** of the edge with the harness channel: capacity is measured
on optimised code, as it ships (a debug build is about 20 times slower and proves nothing about
capacity). The sensor feed runs inside the edge (`load_start`): every 100 ms, one radar scan and
one ADS-B update of every aircraft, simulator traffic only (G-2 R-3). What is timed is the
edge's own work, from a block's arrival to its tracks updated, including any wait for the
edge's lock while the display picture or the islanding buffer runs.

Time-compressed: TC-S-01 says 8 hours and TC-S-05 holds each step 10 minutes; here the holds
are 30 s and 15 s. The rates are steady after the first second, so longer holds measure the
same thing. Every result is kept as CI evidence (`test-harness/evidence/`).
"""
from __future__ import annotations

import os
import shutil
import tempfile
import time
from pathlib import Path

import pytest

from nexus_harness.services import REPO_ROOT, ServicesTarget
from nexus_harness.target import Unsupported

PER_EDGE = 750                         # blueprint 3.4 (Sprint 7): up to 750 per edge
RATED = 750                            # services/edge link::RATED_TRACKS
EDGES = 10                             # ten edges carry the maximum
MAXIMUM = 7_500                        # system-wide maximum (5,500 baseline fits in 8 edges)
BUDGET_MS = 50.0                       # FR-1.2: edge processing per update
MIN_HZ = 10.0                          # per track
RELEASE = Path(os.environ.get("NEXUS_RELEASE_BIN_DIR", REPO_ROOT / "target" / "release"))


def edge(**kw) -> ServicesTarget:
    if not (RELEASE / "nexus-edge").exists():
        msg = f"SC-1 needs a release build of the edge with the harness at {RELEASE} " \
              "(cargo build --release --features nexus-edge/harness,nexus-core/harness)"
        if os.environ.get("NEXUS_REQUIRE_RELEASE") == "1":
            pytest.fail(msg)
        pytest.skip(msg)
    try:
        t = ServicesTarget(bin_dir=RELEASE, **kw)
    except Unsupported as exc:
        pytest.skip(f"SC-1 needs the services: {exc}")
    if "capacity_feed" not in t.capabilities("nexus-edge"):
        t.close()
        pytest.skip("edge built without the capacity feed")
    return t


def hold(t: ServicesTarget, count: int, seconds: float, t0_s: float = 0.0) -> dict:
    t.load_start(count=count, t0_s=t0_s)
    time.sleep(seconds)
    r = t.load_stop()
    # The feed itself: every scan the schedule reached was delivered, late or not.
    assert r["scans"] == r["slots"], f"feed skipped {r['slots'] - r['scans']} scans"
    return r


def within_limits(r: dict) -> list[str]:
    """Every way a run can break the baseline's limits; empty when it holds."""
    bad = []
    if r["block_ms"]["max"] > BUDGET_MS:
        bad.append(f"slowest block {r['block_ms']['max']} ms > {BUDGET_MS} ms")
    if r["late_scans"]:
        bad.append(f"{r['late_scans']} scans late (worst lag {r['worst_lag_ms']} ms)")
    if r["min_track_update_hz"] < MIN_HZ:
        bad.append(f"slowest track {r['min_track_update_hz']} Hz < {MIN_HZ} Hz")
    if r["tracks_short_of_reports"] or r["measurements"] != r["expected_measurements"]:
        bad.append(f"drops: {r['tracks_short_of_reports']} tracks short, "
                   f"{r['measurements']} of {r['expected_measurements']} reports")
    if r["refused_blocks"]:
        bad.append(f"{r['refused_blocks']} blocks refused")
    if r["aircraft_without_track"] or r["tracks_for_feed"] != r["count"]:
        bad.append(f"duplicates or losses: {r['tracks_for_feed']} tracks for {r['count']} aircraft")
    return bad


def summary(r: dict) -> dict:
    return {k: r[k] for k in ("count", "seconds", "scans", "late_scans", "worst_lag_ms",
                              "block_ms", "scan_ms", "min_track_update_hz", "measurements",
                              "expected_measurements", "tracks", "tracks_for_feed",
                              "tracks_short_of_reports", "track_update_max_ms", "link")}


@pytest.mark.case("TC-S-01")
def test_one_edge_holds_750_tracks_within_50_ms_at_10_hz_with_no_drops_or_duplicates(ev):
    t = edge()
    try:
        t0 = t.now
        r = hold(t, PER_EDGE, 30)
        t1 = t.now
        display_hz = t.display_rate_hz(t0 + 2_000, t1 - 1_000)
        t.wait(10)
        overloads = t.log.select("edge_overload", after=t0)
    finally:
        t.close()
    ev.record(edge_build="release", **summary(r), display_frames_hz=round(display_hz, 1),
              overload_events=len(overloads))
    ev.notes.append("Time-compressed: 30 s at full rate stands in for TC-S-01's 8 h.")
    assert r["link"] == "HEALTHY"
    assert within_limits(r) == []
    assert r["tracks"] == PER_EDGE, "one track per aircraft, none extra"
    assert display_hz >= MIN_HZ, "the console keeps getting pictures at full load"
    assert overloads == [], "750 is within the rated capacity"


@pytest.mark.case("TC-S-01")
def test_ten_edges_side_by_side_carry_7500_tracks_within_the_limits(ev):
    """Ten edge processes at once, 750 each, sharing this machine's cores (7,500 in all)."""
    edges = []
    try:
        for i in range(EDGES):
            edges.append(edge())
        for i, t in enumerate(edges):
            t.load_start(count=PER_EDGE, seed=100 + i)
        time.sleep(30)
        results = [t.load_stop() for t in edges]
    finally:
        for t in edges:
            t.close()
    per_edge = [{"edge": i, **summary(r), "within_limits": within_limits(r)}
                for i, r in enumerate(results)]
    total = sum(r["tracks"] for r in results)
    ev.record(edge_build="release", edges=EDGES, cpus=os.cpu_count(), total_tracks=total,
              slowest_block_ms=max(r["block_ms"]["max"] for r in results), per_edge=per_edge)
    ev.notes.append("Ten edges run side by side on one machine: harder than the field, where "
                    "each edge has its own computer. Time-compressed: 30 s at full rate.")
    for p in per_edge:
        assert p["within_limits"] == [], p
        assert p["tracks"] == PER_EDGE
    assert total == MAXIMUM


@pytest.mark.case("TC-S-01")
def test_headroom_above_750_per_edge_is_measured_and_recorded(ev):
    """Steps up from 750 until a limit breaks; the last count that held is the headroom."""
    t = edge()
    steps, held, t0_s = [], 0, 0.0
    try:
        for count in (750, 1_000, 1_500, 2_000, 3_000, 4_000, 5_000, 6_000, 8_000, 10_000):
            r = hold(t, count, 8, t0_s)
            t0_s = r["t_end_s"]
            bad = within_limits(r)
            steps.append({**summary(r), "within_limits": not bad, "why_not": bad})
            if bad:
                break
            held = count
    finally:
        t.close()
    ev.record(edge_build="release", rated_tracks=RATED, held_within_limits=held,
              headroom_x=round(held / RATED, 1), steps=steps)
    ev.notes.append("Headroom: the most tracks, in the steps listed, at which every time and "
                    "no-drop limit held on one edge (release build, CI runner). Above 750 the "
                    "overload rule applies (TC-S-05): the operator is warned, nothing is dropped.")
    assert steps[0]["within_limits"], steps[0]["why_not"]
    assert held >= RATED


@pytest.fixture
def buffer_dir():
    d = Path(tempfile.mkdtemp(prefix="nad-sc1-svc-")) / "buffer"
    yield d
    shutil.rmtree(d.parent, ignore_errors=True)


@pytest.mark.case("TC-S-04")
def test_islanded_capacity_is_measured_and_holds_the_baseline(ev, buffer_dir):
    # Islanded, the edge also seals every live track into the encrypted buffer (N-5).
    t = edge(keystore=True, edge_env={"NAD_BUFFER_DIR": str(buffer_dir)})
    steps, capacity, t0_s = [], 0, 0.0
    try:
        t.link_keys(key_id=f"n9{time.time_ns() % 10**12}", generate=True)
        t.buffer_start(generate=True)
        t.cut_backhaul()
        t.wait(500)
        for count in (750, 1_500, 3_000, 5_000, 6_000, 8_000, 10_000, 12_000):
            r = hold(t, count, 10, t0_s)
            t0_s = r["t_end_s"]
            bad = within_limits(r)
            steps.append({**summary(r), "within_limits": not bad, "why_not": bad})
            if bad:
                break
            capacity = count
        buf = t.buffer_status()
    finally:
        t.close()
    ev.record(edge_build="release", islanded_capacity_tracks=capacity, steps=steps,
              buffer_records=buf["records"], buffer_dropped=buf["dropped_records"],
              buffer_error=buf["last_error"])
    ev.notes.append("Capacity: the most tracks, in the steps listed, at which every limit "
                    "held while islanded with the encrypted buffer running (sized for 750).")
    assert all(s["link"] == "ISOLATED" for s in steps)
    assert steps[0]["within_limits"], steps[0]["why_not"]
    assert capacity >= PER_EDGE
    assert buf["last_error"] is None and buf["records"] > 0, "the buffer kept up"


@pytest.mark.case("TC-S-05")
def test_overload_is_reported_and_handled_by_the_stated_rule(ev):
    t = edge()
    try:
        t0 = t.now
        r6 = hold(t, 825, 15)                       # 110% of the rated 750
        r10 = hold(t, 1_500, 15, r6["t_end_s"])     # twice the rated figure
        t.wait(10)
        warn = [e.data for e in t.log.select("alert", after=t0)
                if e.data["message"].startswith("Edge over capacity")]
        over = [e.data for e in t.log.select("edge_overload", after=t0)]
        refused = t.log.select("ingest_refused", after=t0)
        # Stop the feed: the tracks age out (20 s) and, 10 s after the last breach, it clears.
        t.wait(35_000, step=500)
        cleared = [e.data for e in t.log.select("edge_overload_cleared", after=t0)]
    finally:
        t.close()
    ev.record(edge_build="release", at_825=summary(r6), at_1500=summary(r10),
              overload_events=over, warnings=len(warn), cleared=cleared)
    ev.notes.append("Time-compressed: 15 s holds stand in for TC-S-05's 10 min.")
    # Reported, once, never silent.
    assert len(over) == 1 and over[0]["tracks"] > RATED and over[0]["rated_tracks"] == RATED
    assert len(warn) == 1, "one WARNING to the operator, not a flood"
    # Handled by the rule: every report processed in order, no track dropped for load.
    for r in (r6, r10):
        assert r["refused_blocks"] == 0 and r["aircraft_without_track"] == 0
        assert r["measurements"] == r["expected_measurements"], "no report shed"
    assert refused == []
    assert r6["tracks"] == 825 and r10["tracks"] == 1_500, "no aircraft hidden"
    assert within_limits(r6) == [] and within_limits(r10) == [], "still within the time limits"
    # Cleared once the load is gone.
    assert len(cleared) == 1 and cleared[0]["worst_tracks"] == 1_500
