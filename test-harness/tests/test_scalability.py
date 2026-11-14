"""System scalability (blueprint Section 3.4): 5,000 concurrent tracks, US standard baseline."""
from __future__ import annotations

import pytest

HOUR = 3_600_000


@pytest.mark.slow
@pytest.mark.case("TC-S-01")
def test_sustained_baseline(make_target, cfg, ev):
    base = cfg["baseline"]
    t = make_target()
    t.wait(8 * HOUR, step=1000)
    rate = t.update_rate_hz(2, t.now // 1000)
    check = t.telemetry_check()
    ev.record(tracks=t.tracks, hours=8, min_track_update_hz=rate,
              updates_per_second=t.tracks * base["track_update_hz"], **check)
    ev.notes.append("Edge processing latency (<= 50 ms, FR-1.2) is measured on staging; "
                    "the simulator checks throughput, ordering and loss.")
    assert t.tracks == base["concurrent_tracks"]
    assert rate >= base["track_update_hz"]
    assert check["ordered"] and check["duplicates"] == 0 and not check["gaps"]


@pytest.mark.case("TC-S-02")
def test_failover_at_baseline(make_target, cfg, ev):
    t = make_target()
    assert t.tracks == cfg["baseline"]["concurrent_tracks"]

    t0 = t.now                                       # 4.1 islanding
    t.cut_backhaul()
    t.wait(500)
    iso = t.first_status("ISOLATED", after=t0).t_ms - t0
    t.restore_backhaul()
    t.wait(1000)

    t1 = t.now                                       # 4.2 N+1 takeover
    t.suppress_heartbeats(t.primary)
    t.wait(1000)
    det = t.log.first("failure_detected", after=t1).t_ms
    take = t.log.first("takeover", after=t1).t_ms - det

    t2 = t.now                                       # 4.3 core failover
    t.core_outage()
    t.wait(10_000, step=50)
    rto = t.log.first("core_failover_complete", after=t2).t_ms - t2

    ev.record(tracks=t.tracks, islanding_ms=iso, takeover_ms=take, core_rto_ms=rto)
    assert iso <= cfg["islanding"]["transition_ms_max"]
    assert take <= cfg["n_plus_1"]["takeover_ms_max"]
    assert rto <= cfg["core_failover"]["rto_ms_max"]


@pytest.mark.slow
@pytest.mark.case("TC-S-08")
def test_72_hour_buffer_at_baseline(make_target, cfg, ev):
    t = make_target()
    assert t.tracks == cfg["baseline"]["concurrent_tracks"]
    t.cut_backhaul()
    t.wait(cfg["islanding"]["buffer_hours"] * HOUR, step=1000)
    ev.record(buffered_events=t.buffered_events(), not_yet_at_core=t.unreplicated_events(),
              dropped=t.dropped_events())
    assert t.dropped_events() == 0
    assert t.buffered_events() == t.unreplicated_events()
