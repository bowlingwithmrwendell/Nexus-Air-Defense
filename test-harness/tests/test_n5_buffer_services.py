"""N-5 (#207): the encrypted ring buffer at the real edge service (TC-4.1-07, TC-4.1-08).

Synthetic traffic only (G-2 R-3). The key store is SoftHSM with the throwaway CI token; the
buffer key is made in it on first use (CI) and never leaves it. The 72-hour capacity itself is
proven time-compressed in crates/ring-buffer (TC-S-08); here the edge stores, refuses to show
anything readable, drops the oldest when full and reports write failures.
"""
from __future__ import annotations

import math
import shutil
import tempfile
import time
from collections import Counter
from pathlib import Path

import pytest

from nexus_harness.services import ServicesTarget
from nexus_harness.target import Unsupported

SEED, COUNT = 17, 4
TICK_MS = 200


def start(buffer_dir: Path, **env: str) -> ServicesTarget:
    try:
        t = ServicesTarget(keystore=True, edge_env={
            "NAD_BUFFER_DIR": str(buffer_dir), "NAD_BUFFER_TICK_MS": str(TICK_MS), **env})
    except Unsupported as exc:
        pytest.skip(f"N-5 needs the services and the key store: {exc}")
    if "track_buffer" not in t.capabilities("nexus-edge"):
        t.close()
        pytest.skip("edge built without the track buffer")
    t.link_keys(key_id=f"b{time.time_ns() % 10**12}", generate=True)
    return t


@pytest.fixture
def buffer_dir():
    d = Path(tempfile.mkdtemp(prefix="nad-n5-svc-")) / "buffer"
    yield d
    shutil.rmtree(d.parent, ignore_errors=True)


def feed(t, scans):
    for k in scans:
        assert t.ingest_scenario(seed=SEED, count=COUNT, t_s=float(k))["refused_blocks"] == 0
        t.wait(700)


def entropy(b: bytes) -> float:
    n = Counter(b)
    return -sum(c / len(b) * math.log2(c / len(b)) for c in n.values())


def test_nothing_is_buffered_while_connected_and_tracks_are_buffered_when_cut(buffer_dir):
    t = start(buffer_dir)
    try:
        r = t.buffer_start(generate=True)
        assert r["sizing"]["tracks"] == 750 and r["sizing"]["interval_s"] == 5
        assert 45e9 < r["sizing"]["capacity_bytes"] < 48e9, "default about 46 GB (750 per edge)"
        feed(t, range(3))
        assert t.buffer_status()["records"] == 0, "connected: nothing buffered"

        t.cut_backhaul()
        feed(t, range(3, 6))
        st = t.buffer_status()
        assert st["records"] >= 2 * COUNT, st
        assert st["last_error"] is None

        t.restore_backhaul()
        t.wait(600)
        settled = t.buffer_status()["records"]
        feed(t, range(6, 8))
        assert t.buffer_status()["records"] == settled, "rejoined: no more buffering"
    finally:
        t.close()


def test_only_live_tracks_are_buffered(buffer_dir):
    # N-9 moved the buffer's work off the edge's lock (it now copies the tracker); a track that
    # has gone stale (no report for 6 s) must still not be stored.
    t = start(buffer_dir)
    try:
        t.buffer_start(generate=True)
        t.cut_backhaul()
        feed(t, range(2))
        assert t.buffer_status()["records"] >= COUNT
        t.wait(7_000, step=100)                  # every track stale (6 s without a report)
        before = t.buffer_status()["records"]
        t.wait(1_000, step=100)                  # five more buffer ticks
        assert t.buffer_status()["records"] == before, "stale tracks are not buffered"
    finally:
        t.close()


def test_the_buffer_files_hold_nothing_readable(buffer_dir):
    # TC-4.1-07: copy the files and scan them for what an attacker would look for.
    t = start(buffer_dir)
    try:
        t.buffer_start(generate=True)
        feed(t, range(2))
        ids = {t.track_telemetry(int(i))["telemetry"]["track_id"] for i in t.track_ids()}
        t.cut_backhaul()
        feed(t, range(2, 6))
        assert t.buffer_status()["records"] > 0
    finally:
        t.close()
    data = b"".join(p.read_bytes() for p in sorted(buffer_dir.iterdir()))
    assert len(data) > 10_000
    for needle in [*ids, "EDGE-US-SW-04", "telemetry.track", "nad.track-envelope", "track_id",
                   "kinematics", "latitude_deg"]:
        assert needle.encode() not in data, f"{needle!r} readable in the buffer"
    assert entropy(data) > 7.9


def test_records_survive_a_restart_of_the_edge(buffer_dir):
    t = start(buffer_dir)
    try:
        t.buffer_start(generate=True)
        feed(t, range(2))
        t.cut_backhaul()
        feed(t, range(2, 4))
        before = t.buffer_status()["records"]
        assert before > 0
        t.restart_edge()
        t.link_keys(key_id=f"b{time.time_ns() % 10**12}", generate=True)
        r = t.buffer_start(generate=True)
        assert r["found_records"] >= before and r["bad_records"] == 0, r
    finally:
        t.close()


def test_when_full_the_oldest_are_dropped_logged_and_alerted(buffer_dir):
    # A buffer of about 40 records instead of 46 GB, so it fills in seconds.
    t = start(buffer_dir, NAD_BUFFER_BYTES="48000")
    try:
        t.buffer_start(generate=True)
        feed(t, range(2))
        t.cut_backhaul()
        t0 = t.now
        before = t.track_info()["updates"]
        feed(t, range(2, 10))
        st = t.buffer_status()
        assert st["dropped_records"] > 0
        assert st["bytes"] <= 48_000, "never more than the capacity"
        drops = [e.data for e in t.log.select("buffer_dropped", after=t0)]
        assert drops and all(d["from_ms"] <= d["to_ms"] for d in drops)
        assert sum(d["records"] for d in drops) == st["dropped_records"]
        alerts = [e.data for e in t.log.select("alert", after=t0) if "buffer full" in e.data["message"]]
        assert alerts and alerts[0]["level"] == "WARNING" and "keeping the newest" in alerts[0]["message"]
        assert t.track_info()["updates"] > before, "tracking never stopped"
    finally:
        t.close()


def test_a_disk_failure_is_alerted_and_tracking_carries_on(buffer_dir):
    # Small segments, so the buffer must open new files; then the disk goes away.
    t = start(buffer_dir, NAD_BUFFER_BYTES="64000")
    try:
        t.buffer_start(generate=True)
        feed(t, range(2))
        t.cut_backhaul()
        feed(t, range(2, 3))
        shutil.rmtree(buffer_dir)
        t0 = t.now
        before = t.track_info()["updates"]
        feed(t, range(3, 9))
        fails = t.log.select("buffer_write_failed", after=t0)
        assert len(fails) >= 2, f"every failing round is logged ({len(fails)})"
        alerts = [e.data for e in t.log.select("alert", after=t0) if "write failed" in e.data["message"]]
        assert len(alerts) == 1 and alerts[0]["level"] == "WARNING", "one Warning, not a flood"
        assert "tracking and display continue" in alerts[0]["message"]
        assert t.buffer_status()["last_error"]
        assert t.track_info()["updates"] > before, "tracking never stopped"
    finally:
        t.close()
