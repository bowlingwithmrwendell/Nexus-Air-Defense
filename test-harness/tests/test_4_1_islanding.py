"""Section 4.1 Edge Node Autonomous Islanding (link-loss protocol)."""
from __future__ import annotations

import pytest

from nexus_harness import faults
from nexus_harness.evidence import worst_case
from nexus_harness.schemas import assert_valid

HOUR = 3_600_000
IFACE = "bh0"  # staging backhaul interface name; set per site


def _isolate(t) -> int:
    """Cut the WAN and return the time the node reported ISOLATED."""
    t0 = t.now
    t.cut_backhaul()
    t.wait(500)
    ev = t.first_status("ISOLATED", after=t0)
    assert ev is not None, "node never reported ISOLATED"
    return ev.t_ms


@pytest.mark.case("TC-4.1-01")
def test_islanding_on_full_wan_cut(make_target, cfg, ev):
    limit = cfg["islanding"]["transition_ms_max"]

    def run(i: int) -> float:
        t = make_target(seed=i)
        t0 = t.now
        t.cut_backhaul()
        t.wait(500)
        iso = t.first_status("ISOLATED", after=t0)
        assert iso is not None
        health = t.log.first("health", after=t0)
        assert_valid("system.health.v1", health.data["payload"])
        t.restore_backhaul()
        return iso.t_ms - t0

    worst, runs = worst_case(run)
    ev.record(worst_ms=worst, runs_ms=runs, limit_ms=limit, fault_cmd=faults.link_down(IFACE))
    assert worst <= limit, f"worst islanding time {worst} ms > {limit} ms"


@pytest.mark.case("TC-4.1-02")
def test_islanding_on_packet_loss(make_target, cfg, ev):
    isl = cfg["islanding"]

    def run(i: int) -> float:
        t = make_target(seed=i)
        t0 = t.now
        t.set_loss(6)
        t.wait(1500)
        iso = t.first_status("ISOLATED", after=t0)
        t.set_loss(0)
        assert iso is not None
        window_end = t0 + isl["loss_window_ms"]
        assert iso.t_ms >= window_end, "islanded before the 500 ms loss window closed"
        return iso.t_ms - window_end

    worst, runs = worst_case(run)
    ev.record(worst_ms_after_window=worst, runs_ms=runs, fault_cmd=faults.netem_loss(IFACE, 6))
    assert worst <= isl["transition_ms_max"]


@pytest.mark.case("TC-4.1-03")
def test_no_false_trigger_below_threshold(make_target, ev):
    t = make_target()
    t0 = t.now
    t.set_loss(4)                                    # 4 % for 2 s: below the 5 % threshold
    t.wait(2000)
    t.set_loss(0)
    t.wait(1000)
    t.set_loss(6)                                    # 6 % but only 400 ms: shorter than the window
    t.wait(400)
    t.set_loss(0)
    t.wait(1000)
    ev.record(isolations=len(t.log.select("status", after=t0)))
    assert t.first_status("ISOLATED", after=t0) is None, "node islanded below the trigger threshold"
    assert t.edge_status == "HEALTHY"


@pytest.mark.case("TC-4.1-04")
def test_tracking_continues(make_target, cfg, ev):
    t = make_target()
    hz = cfg["baseline"]["track_update_hz"]
    start_s = t.now // 1000
    _isolate(t)
    t.wait(10 * 60_000, step=100)                    # 10 minutes isolated
    worst_rate = t.update_rate_hz(start_s + 1, t.now // 1000)
    ev.record(min_track_update_hz=worst_rate, tracks=t.tracks, isolated_minutes=10)
    ev.require_signoff("Tester watched the edge console for 10 min: no gaps or frozen tracks",
                       "Screen recording attached")
    assert t.edge_status == "ISOLATED"
    assert worst_rate >= hz, f"track updates fell to {worst_rate:.2f} Hz during islanding"


@pytest.mark.case("TC-4.1-05")
def test_no_cached_logins(make_target, cfg, ev):
    """Strict Access by Default: no login is ever accepted from cached credentials."""
    assert cfg["access"]["cached_logins_allowed"] is False
    t = make_target()
    t_iso = _isolate(t)
    tried = {}
    for label, at_ms in (("T+1m", 60_000), ("T+3h59m", 3 * HOUR + 59 * 60_000), ("T+4h01m", 4 * HOUR + 60_000)):
        t.wait(t_iso + at_ms - t.now, step=1000)
        tried[label] = t.edge_login("op.alvarez")
        audit = t.log.select("audit")[-1].data["payload"]
        assert_valid("security.audit.v1", audit)
        assert audit["threat_indicators"] == ["NO_CACHED_LOGIN"]
    remote = t.edge_login("op.remote", local=False)
    ev.record(on_site_logins=tried, remote_login=remote)
    assert set(tried.values()) == {"DENY"}, f"an isolated edge accepted a cached login: {tried}"
    assert remote == "DENY"


@pytest.mark.case("TC-4.1-06")
def test_sessions_read_only_on_islanding(make_target, cfg, ev):
    """DD-01: every session drops to read-only on islanding; seeing never stops."""
    limit = cfg["access"]["readonly_on_island_ms_max"]
    hz = cfg["baseline"]["track_update_hz"]

    def run(i: int) -> float:
        t = make_target(seed=i)
        assert t.edge_login("op.alvarez") == "ALLOW"
        assert t.edge_login("op.remote", local=False) == "ALLOW"
        assert t.edge_control("op.alvarez") == "ALLOW"          # control works while connected
        start_s = t.now // 1000
        t0 = t.now
        t.cut_backhaul()
        t.wait(500)
        ro = t.log.first("sessions_read_only", after=t0)
        assert ro is not None, "sessions were never dropped to read-only"
        assert t.edge_session_mode("op.alvarez") == "READ_ONLY"
        assert t.edge_session_mode("op.remote") is None, "remote session survived islanding"
        assert t.edge_control("op.alvarez") == "DENY", "a pre-islanding session kept control"
        t.wait(60_000, step=100)
        rate = t.update_rate_hz(start_s + 1, t.now // 1000)
        assert rate >= hz, f"track display fell to {rate:.2f} Hz in read-only mode"
        return ro.t_ms - t0

    worst, runs = worst_case(run)
    ev.record(worst_ms=worst, runs_ms=runs, limit_ms=limit)
    assert worst <= limit, f"sessions went read-only {worst} ms after the cut (> {limit} ms)"


@pytest.mark.slow
@pytest.mark.case("TC-4.1-08")
def test_72_hour_buffer_capacity(make_target, cfg, ev):
    t = make_target()
    _isolate(t)
    t.wait(cfg["islanding"]["buffer_hours"] * HOUR, step=1000)
    ev.record(hours=cfg["islanding"]["buffer_hours"], buffered_events=t.buffered_events(),
              not_yet_at_core=t.unreplicated_events(), dropped=t.dropped_events())
    ev.require_signoff("Push past capacity and confirm overflow follows the defined policy "
                       "(open question: drop oldest, drop newest or stop?)")
    assert t.dropped_events() == 0
    assert t.buffered_events() == t.unreplicated_events(), "telemetry missing before 72 h"


@pytest.mark.case("TC-4.1-09")
def test_chronological_replay(make_target, ev):
    t = make_target()
    _isolate(t)
    t.wait(HOUR, step=100)
    buffered = t.buffered_events()
    t.restore_backhaul()
    t.wait(1000)
    check = t.telemetry_check()
    ev.record(buffered_events=buffered, **check)
    assert t.edge_status == "HEALTHY"
    assert check["ordered"] and check["duplicates"] == 0 and not check["gaps"]


@pytest.mark.case("TC-4.1-10")
def test_flapping_link(make_target, ev):
    t = make_target()
    owner = t.vip_owner
    t0 = t.now
    cycles = 300_000 // 4000                         # up/down every 2 s for 5 min
    for _ in range(cycles):
        t.cut_backhaul()
        t.wait(2000)
        t.restore_backhaul()
        t.wait(2000)
    t.wait(1000)
    statuses = [e.data["status"] for e in t.log.select("status", after=t0)]
    check = t.telemetry_check()
    ev.record(cycles=cycles, transitions=len(statuses), fault_cmd=faults.flap_script(IFACE), **check)
    assert statuses.count("ISOLATED") == cycles and statuses.count("HEALTHY") == cycles
    assert check["ordered"] and check["duplicates"] == 0 and not check["gaps"]
    assert t.vip_owner == owner, "flapping caused an unexpected failover"
