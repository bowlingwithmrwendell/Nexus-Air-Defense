"""HZ-1 (#382; TC-G-03): clock sync loss on the real edge and the real core.

The edge checks its wall clock against the core's time every second, and holds over on its
monotonic clock while isolated. 2 s off raises a Warning; a clock that cannot be checked is an
alarm too (fail safe). Islanding and replay are ordered by the buffer's sequence numbers, never
by the clock: here the clock is stepped backwards and forwards while the edge is isolated and
while it replays, and every record reaches the real core once, in sequence order.

The harness steps the edge's clock (`clock_step`, standing in for `date -s` on staging) and
carries the replay to the core, as the bus will (WIRE-1). Synthetic traffic only (G-2 R-3);
throwaway CI key store.
"""
from __future__ import annotations

import shutil
import tempfile
import time
from pathlib import Path

import pytest

from nexus_harness.services import ServicesTarget
from nexus_harness.target import Unsupported

SEED, COUNT = 23, 4
TICK_MS = 200
CHECK_MS = 1_000


def need(t: ServicesTarget) -> None:
    if "clock_watch" not in t.capabilities("nexus-edge"):
        t.close()
        pytest.skip("edge built without the HZ-1 clock check")


@pytest.fixture
def edge():
    try:
        t = ServicesTarget()
    except Unsupported as exc:
        pytest.skip(f"services not built for the harness: {exc}")
    need(t)
    yield t
    t.close()


@pytest.fixture
def buffered():
    d = Path(tempfile.mkdtemp(prefix="nad-hz1-svc-")) / "buffer"
    try:
        t = ServicesTarget(keystore=True, edge_env={
            "NAD_BUFFER_DIR": str(d), "NAD_BUFFER_TICK_MS": str(TICK_MS)})
    except Unsupported as exc:
        pytest.skip(f"HZ-1 replay needs the services and the key store: {exc}")
    need(t)
    if "track_buffer" not in t.capabilities("nexus-edge"):
        t.close()
        pytest.skip("edge built without the track buffer")
    try:
        t.link_keys(key_id=f"hz1-{time.time_ns() % 10**12}", generate=True)
        t.buffer_start(generate=True)
        yield t
    finally:
        t.close()
        shutil.rmtree(d.parent, ignore_errors=True)


def alarms(t, after):
    return [e.data for e in t.log.select("clock_alarm") if e.t_ms >= after]


def clock_warnings(t, after):
    return [e.data for e in t.log.select("alert")
            if e.t_ms >= after and "clock" in e.data["message"] and e.data["level"] == "WARNING"]


def test_two_seconds_raises_a_warning_below_it_does_not_and_it_clears_when_put_right(edge):
    t = edge
    t.wait(1_500)
    assert t.clock_status()["alarm"] is None
    t0 = t.now
    t.drift_clock(1_900)
    t.wait(2 * CHECK_MS + 200)
    assert alarms(t, t0) == [], "an alarm below 2 s"
    assert abs(t.clock_status()["estimate"]["offset_ms"] - 1_900) <= 50
    t1 = t.now
    t.drift_clock(100)
    t.wait(CHECK_MS + 300)
    got = alarms(t, t1)
    assert len(got) == 1 and got[0]["alarm"] == "CLOCK_DRIFT", got
    assert got[0]["reference"] == "CORE" and abs(got[0]["offset_ms"] - 2_000) <= 50, got
    assert clock_warnings(t, t1), "the alarm reached the alert path as a Warning"
    # Put right: the alarm clears only after 10 s without a problem.
    t2 = t.now
    t.drift_clock(-2_000)
    t.wait(5_000)
    assert t.clock_status()["alarm"] is not None, "cleared too soon"
    t.wait(7_000)
    cleared = [e for e in t.log.select("clock_alarm_cleared") if e.t_ms >= t2]
    assert cleared and cleared[0].data["was"] == "CLOCK_DRIFT"
    assert t.clock_status()["alarm"] is None


def test_isolated_a_backwards_step_is_caught_by_the_monotonic_hold_over(edge):
    t = edge
    t.wait(1_500)
    t.cut_backhaul()
    t.wait(500)
    assert t.edge_status == "ISOLATED"
    t0 = t.now
    t.drift_clock(-2_500)
    t.wait(CHECK_MS + 300)
    got = alarms(t, t0)
    assert got and got[0]["alarm"] == "CLOCK_DRIFT" and got[0]["reference"] == "HOLDOVER", got
    assert abs(got[0]["offset_ms"] + 2_500) <= 50, got
    # Back on the link, the core's time confirms it; still one alarm, not cleared.
    t.restore_backhaul()
    t.wait(2 * CHECK_MS)
    st = t.clock_status()
    assert st["alarm"]["alarm"] == "CLOCK_DRIFT" and st["estimate"]["source"] == "CORE", st
    assert len(alarms(t, t0)) == 1


def test_connected_with_no_core_time_is_an_alarm_never_silently_ok(edge):
    t = edge
    t.wait(1_500)
    t0 = t.now
    t.hold_core_time(True)
    t.wait(10_000 + 2 * CHECK_MS)
    got = alarms(t, t0)
    assert got and got[0]["alarm"] == "CLOCK_UNVERIFIED" and got[0]["why"] == "CORE_TIME_SILENT", got
    assert clock_warnings(t, t0)


@pytest.mark.case("TC-G-03")
def test_clock_jumps_during_islanding_and_replay_never_reorder_or_drop_a_track(buffered, ev):
    t = buffered

    def feed(scans):
        for k in scans:
            assert t.ingest_scenario(seed=SEED, count=COUNT, t_s=float(k))["refused_blocks"] == 0
            t.wait(700)

    feed(range(2))
    t.stop_time_sync()
    t.cut_backhaul()
    t.wait(300)
    assert t.edge_status == "ISOLATED"
    # While isolated: back 2.5 s, on 3 s, back 2 s (net -1.5 s): records are stamped out of order.
    steps = []
    for k, step in zip(range(2, 8, 2), (-2_500, 3_000, -2_000)):
        feed(range(k, k + 2))
        t.drift_clock(step)
        steps.append(step)
    feed(range(8, 10))
    t.restore_backhaul()
    t.wait(500)
    n = t.buffer_status()["pending"]
    assert n >= 4 * COUNT, n
    # Replay part of it, step the clock back 1 s mid-replay, replay the rest.
    first = t.replay_to_core(max_records=5, batches=1)
    t.drift_clock(-1_000)
    steps.append(-1_000)
    answers = first + t.replay_to_core(max_records=7)

    seqs = [a["seq"] for a in answers]
    stamps = [a["track"]["timestamp_utc"] for a in answers if a.get("accepted")]
    refused = [a.get("refusal") for a in answers if not a.get("accepted")]
    alarm = t.log.select("clock_alarm")
    ev.record(records=n, steps_ms=steps, refused=refused, stamps_in_order=stamps == sorted(stamps),
              clock_alarms=[a.data for a in alarm])
    assert refused == [], f"the core refused replayed tracks: {refused}"
    assert len(answers) == n, "every buffered record reached the core"
    assert seqs == list(range(seqs[0], seqs[0] + n)), "by sequence number, each once, none missing"
    assert stamps != sorted(stamps), "the clock really did jump (stamps out of order)"
    assert len({a["track"]["event_id"] for a in answers}) == n, "no duplicate events"
    assert t.buffer_status()["pending"] == 0
    assert alarm and alarm[0].data["alarm"] == "CLOCK_DRIFT", "the 2.5 s step raised the alarm"
