"""HZ-4 (#383): the standby carries full load (TC-S-03; blueprint 4.2 and 3.4).

```text
  host A (primary, holds the virtual IP)          host B (standby)
    750 aircraft, 10 Hz, every report ──replication──► the same 750 tracks, bit for bit
         │ heartbeats stop (A fails)
         ▼
    fenced by its BMC (powered off)                 takes the virtual IP (N-7, N-8)
                                                    750 aircraft, 10 Hz, ALONE
                                                    timed: latency, drops, alarms, CPU
```

After an N+1 takeover at the rated 750 tracks per edge (blueprint 3.4, SC-1), the standby runs
the site on its own. TC-S-03 runs it alone for 1 h; here the hold is time-compressed to 30 s, as
ADR-011 does for TC-S-01, because the rates are steady after the first second. Set
`NAD_TC_S03_HOLD_S` for a longer local soak.

Services target, **release build** with the harness channel, exactly as the N-9 / SC-1 capacity
tests (`test_n9_capacity_services.py`): capacity is measured on optimised code, as it ships.
The sensor feed runs inside the edge (`load_start`) and goes to whichever host holds the
virtual IP. Simulator traffic only (G-2 R-3). The heartbeat key is made in the throwaway key
store, as in N-7.

The limits are the blueprint's, not tuned to this machine (CI runners are slower):
- edge processing <= 50 ms per sensor block (FR-1.2), >= 10 Hz per track, no late scans
- no report dropped, one track per aircraft, and the same tracks before and after takeover
- takeover within 150 ms of detection (4.2), at full load
- alarms: the failover WARNING and nothing else; no overload while carrying the rated 750
"""
from __future__ import annotations

import math
import os
import time
from pathlib import Path

import pytest

from nexus_harness.services import CHANNEL, NODE_A, REPO_ROOT, ServicesTarget
from nexus_harness.target import Unsupported

PER_EDGE = 750                          # blueprint 3.4: up to 750 tracks per edge (SC-1)
BUDGET_MS = 50.0                        # FR-1.2: edge processing per update
MIN_HZ = 10.0                           # per track
PAIR_S = 10.0                           # the pair at full load before the primary fails
LEAD_S = 2.0                            # the feed runs this long before the heartbeats stop
HOLD_S = float(os.environ.get("NAD_TC_S03_HOLD_S", "30"))   # TC-S-03: 1 h, time-compressed
RELEASE = Path(os.environ.get("NEXUS_RELEASE_BIN_DIR", REPO_ROOT / "target" / "release"))


def pair() -> ServicesTarget:
    if not (RELEASE / "nexus-edge").exists():
        msg = f"HZ-4 needs a release build of the edge with the harness at {RELEASE} " \
              "(cargo build --release --features nexus-edge/harness,nexus-core/harness)"
        if os.environ.get("NEXUS_REQUIRE_RELEASE") == "1":
            pytest.fail(msg)
        pytest.skip(msg)
    try:
        t = ServicesTarget(bin_dir=RELEASE, cluster=True)
    except Unsupported as exc:
        pytest.skip(f"HZ-4 needs the N+1 pair: {exc}")
    if "capacity_feed" not in t.capabilities("nexus-edge"):
        t.close()
        pytest.skip("edge built without the capacity feed")
    return t


def within_limits(r: dict) -> list[str]:
    """Every way a run breaks the limits (as N-9 / SC-1); empty when it holds."""
    bad = []
    if r["scans"] != r["slots"]:
        bad.append(f"feed skipped {r['slots'] - r['scans']} scans")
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
    if r["aircraft_without_track"] or r["tracks_for_feed"] != r["count"] or r["tracks"] != r["count"]:
        bad.append(f"duplicates or losses: {r['tracks']} tracks, {r['tracks_for_feed']} "
                   f"for the feed's {r['count']} aircraft")
    return bad


def summary(r: dict) -> dict:
    return {k: r[k] for k in ("count", "seconds", "scans", "late_scans", "worst_lag_ms",
                              "block_ms", "scan_ms", "encode_ms_p50", "min_track_update_hz",
                              "measurements", "expected_measurements", "tracks",
                              "tracks_for_feed", "tracks_short_of_reports",
                              "track_update_max_ms", "overload", "link")}


def cpu_s(t: ServicesTarget, node: str) -> float | None:
    """CPU seconds (user + system) the host's process has used; None off Linux."""
    try:
        with open(f"/proc/{t.services[CHANNEL[node]].proc.pid}/stat") as fh:
            fields = fh.read().rsplit(")", 1)[1].split()
        return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError, IndexError):
        return None


def rss_mb(t: ServicesTarget, node: str) -> float | None:
    try:
        with open(f"/proc/{t.services[CHANNEL[node]].proc.pid}/status") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    return round(int(line.split()[1]) / 1024, 1)
    except (OSError, ValueError):
        pass
    return None


def in_step(t: ServicesTarget, timeout_s: float = 5.0) -> dict:
    """Waits until the standby has applied every frame the primary has written."""
    end = time.monotonic() + timeout_s
    while True:
        p, s = t.cluster_status(t.primary), t.cluster_status(t.standby)
        if s["rep_applied"] >= p["rep_written"] > 0:
            return {"written": p["rep_written"], "applied": s["rep_applied"]}
        if time.monotonic() > end:
            raise AssertionError(f"standby not in step: {s['rep_applied']} of {p['rep_written']}")
        time.sleep(0.01)


def tracks_of(t: ServicesTarget, node: str) -> dict:
    return {tr["id"]: tr for tr in t.track_state_of(node)}


def same_tracks(t: ServicesTarget, timeout_s: float = 2.0) -> tuple[dict, int]:
    """The standby's tracks once they equal the primary's, and how many reads that took.

    `rep_written` counts frames already sent; at 750 tracks the primary's queue can still hold
    the last blocks when `in_step` first agrees (found in the 20-run check, 1 run in 16: the
    standby one hit behind on part of the tracks). So the states are read again until they
    match; a standby that never catches up still fails here.
    """
    end = time.monotonic() + timeout_s
    reads = 0
    while True:
        reads += 1
        s, p = tracks_of(t, t.standby), tracks_of(t, t.primary)
        if s == p:
            return s, reads
        if time.monotonic() > end:
            diff = [i for i in p if s.get(i) != p[i]]
            raise AssertionError(f"the standby does not hold what the primary holds: "
                                 f"{len(diff)} of {len(p)} tracks differ after {timeout_s} s")
        time.sleep(0.05)


@pytest.mark.case("TC-S-03")
def test_the_standby_carries_750_tracks_alone_after_takeover(ev, cfg):
    takeover_max = cfg["n_plus_1"]["takeover_ms_max"]
    t = pair()
    try:
        old = t.primary
        assert old == NODE_A
        new = t.standby

        # 1. The pair at full load: the primary tracks 750 aircraft and replicates every input.
        t_pair = t.now
        t.load_start(count=PER_EDGE)
        time.sleep(PAIR_S)
        t.wait(1)
        # The primary is healthy throughout: a takeover here would be a false failover at the
        # rated load (4.2). Say so plainly, with the heartbeat record, rather than fail later.
        pair_hb = [{"t_ms": e.t_ms, "host": e.source, "kind": e.kind, **e.data}
                   for e in t.log.select(after=t_pair)
                   if e.kind in ("heartbeat_missed", "failure_detected", "takeover",
                                 "heartbeat_refused", "replication_lost")]
        if any(e["kind"] == "takeover" for e in pair_hb):
            ev.record(edge_build="release", false_failover_at_full_load=pair_hb,
                      load_avg=os.getloadavg(), cpus=os.cpu_count())
            pytest.fail(f"false failover while the primary was healthy at {PER_EDGE} tracks: {pair_hb}")
        r_pair = t.load_stop()
        rep = in_step(t)
        before, reads = same_tracks(t)
        rep["state_reads_until_equal"] = reads

        # 2. The primary fails at full load: its heartbeats stop while the feed is running.
        # Its BMC powers it off (N-8), and the feed it was carrying goes with it.
        t.load_start(count=PER_EDGE, t0_s=r_pair["t_end_s"])
        fed_at = time.monotonic()
        time.sleep(LEAD_S)
        t0 = t.now
        t.suppress_heartbeats(old)
        deadline = time.monotonic() + 3.0
        while t.log.first("takeover", after=t0) is None and time.monotonic() < deadline:
            t.wait(20)
        take = t.log.first("takeover", after=t0)
        assert take is not None, "no takeover at full load"
        det = t.log.first("failure_detected", after=t0)
        assert t.vip_owner == new and t.role(old) == "off" and t.fenced(old)

        # 3. The standby, now alone, takes the same sensors (scenario time carries on from the
        # last scan the old primary could have sent; the takeover gap is N-7's TC-4.2 cases).
        resume_s = r_pair["t_end_s"] + math.ceil((time.monotonic() - fed_at) * 10) / 10
        gap_ms = round((time.monotonic() - fed_at - LEAD_S) * 1000)
        t_alone = t.now
        cpu0, wall0 = cpu_s(t, new), time.monotonic()
        t.load_start(count=PER_EDGE, t0_s=resume_s)
        time.sleep(HOLD_S)
        r = t.load_stop()
        cpu1, wall1 = cpu_s(t, new), time.monotonic()
        t1 = t.now
        display_hz = t.display_rate_hz(t_alone + 2_000, t1 - 1_000)
        rss = rss_mb(t, new)
        after = tracks_of(t, new)
        t.wait(200)

        alerts = [e for e in t.log.select("alert", after=t0)]
        during = [e for e in alerts if e.t_ms >= t_alone]
        overloads = t.log.select("edge_overload", after=t0)
        refused = t.log.select("ingest_refused", after=t0)
        lost = t.log.select("replication_lost", after=t0) + t.log.select("replication_gap", after=t0)
        kinds: dict[str, int] = {}
        for e in t.log.select(after=t0):
            kinds[e.kind] = kinds.get(e.kind, 0) + 1
    finally:
        t.close()

    cpu_pct = None
    if cpu0 is not None and cpu1 is not None:
        cpu_pct = round(100.0 * (cpu1 - cpu0) / (wall1 - wall0), 1)
    takeover_ms = take.t_ms - det.t_ms if det else None
    ev.record(edge_build="release", rated_tracks=PER_EDGE, hold_s=HOLD_S,
              plan_hold_s=3600, cpus=os.cpu_count(), load_avg=os.getloadavg(),
              pair=summary(r_pair), replication=rep, pair_heartbeat_events=pair_hb,
              takeover={"cause": take.data["cause"], "detection_to_takeover_ms": takeover_ms,
                        "replicated_inputs": take.data["replicated"], "from": old, "to": new,
                        "sensor_gap_ms": gap_ms},
              alone=summary(r), alone_within_limits=within_limits(r),
              alone_display_frames_hz=round(display_hz, 1),
              alone_cpu_pct_of_one_core=cpu_pct, alone_rss_mb=rss,
              alarms=[{"t_ms": e.t_ms, "host": e.source, "level": e.data.get("level"),
                       "message": e.data.get("message")} for e in alerts],
              alarms_while_alone=len(during), overload_events=len(overloads),
              events_after_failure=kinds)
    ev.notes.append(f"Time-compressed: {HOLD_S:g} s alone at full rate stands in for TC-S-03's "
                    "1 h (as ADR-011 for TC-S-01). CPU includes the in-process feed's encoding "
                    "(the sensors' work, encode_ms_p50 per scan).")
    ev.require_signoff("Tester reviews latency, drops and alarms (TC-S-03)")

    # The pair at full load: within the limits, and the standby kept in step.
    assert within_limits(r_pair) == [], within_limits(r_pair)
    # Failover at full load meets 4.2's time.
    assert take.data["cause"] == "MISSED_HEARTBEATS" and take.data["replicated"] > 0
    assert takeover_ms is not None and takeover_ms <= takeover_max, takeover_ms
    assert lost == [], [e.data for e in lost]
    # Alone: every limit holds at the rated load.
    assert r["link"] == "HEALTHY"
    assert within_limits(r) == [], within_limits(r)
    assert display_hz >= MIN_HZ, "the console keeps getting pictures from the lone host"
    # The same tracks carry on: none lost, none new, none started again. (Planted-bug check:
    # a new primary that starts an empty tracker gets the same IDs back, 1 to 750, from the
    # same traffic, so the IDs alone do not show it; when each track began and its hits do.)
    assert set(after) == set(before), "takeover changed the site's tracks"
    restarted = [i for i in before if after[i]["created_ms"] != before[i]["created_ms"]
                 or after[i]["hits"] < before[i]["hits"] + 2 * r["scans"]]
    assert restarted == [], f"{len(restarted)} tracks started again after the takeover"
    # Alarms: the failover is reported, once; nothing else, and no overload at 750.
    failover = [e for e in alerts if "failover" in e.data["message"]]
    assert len(failover) == 1 and failover[0].source == new and failover[0].data["level"] == "WARNING"
    assert [e.data["message"] for e in alerts if e not in failover] == []
    assert during == [] and overloads == [] and refused == []
