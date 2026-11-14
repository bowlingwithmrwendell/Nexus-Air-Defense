"""Gap analysis: failures outside Section 4.

TBD cases record what the system does and report xfail until the team defines the
intended behavior. They never count as passed.
"""
from __future__ import annotations

import pytest

from nexus_harness import faults

HOUR = 3_600_000


def _tbd(ev, observed: str) -> None:
    ev.record(observed=observed)
    pytest.xfail(f"TBD — observed: {observed}; needs a design decision")


@pytest.mark.case("TC-G-01")
def test_breach_during_islanding(make_target, ev):
    t = make_target()
    t.edge_login("op.ward")
    t.cut_backhaul()
    t.wait(500)
    assert t.edge_status == "ISOLATED"
    t.revoke_at_core("op.ward")
    decision = t.edge_login("op.ward")
    ev.require_signoff("Tester attempted a high-risk action with the revoked credential and noted the result")
    _tbd(ev, f"isolated edge returned {decision} for a credential revoked at the core")


@pytest.mark.case("TC-G-04")
def test_directory_outage(make_target, ev):
    t = make_target()
    t.core_login("op.patel")
    t0 = t.now
    t.directory_outage()
    t.wait(1000)
    still_on = t.session_active("op.patel")
    new_login = t.core_login("op.nguyen")
    alert = t.log.first("alert", after=t0, where=lambda e: e.data["priority"] == "P1")
    ev.record(existing_session_continues=still_on, new_login=new_login, p1_alert=bool(alert))
    ev.notes.append("The fallback for new logins is not defined in the blueprint; the tester records it.")
    ev.require_signoff("Tester tried a new login and recorded which fallback (if any) applied")
    assert still_on, "existing session dropped when the directory went down"
    assert alert is not None


@pytest.mark.case("TC-G-07")
def test_predictor_false_positive(make_target, ev):
    t = make_target()
    t0 = t.now
    t.inject_predicted_score(0.9)                    # the core is healthy
    t.wait(6000, step=50)
    started = t.log.first("core_failover_started", after=t0)
    _tbd(ev, "failover ran on the score alone" if started else "no failover")


@pytest.mark.case("TC-G-08")
def test_predictor_false_negative(make_target, cfg, ev):
    t = make_target()
    t.inject_predicted_score(0.0)                    # no warning from the predictor
    t0 = t.now
    t.core_outage()
    t.wait(10_000, step=50)
    done = t.log.first("core_failover_complete", after=t0)
    ev.record(rto_ms=done.t_ms - t0 if done else None)
    assert done is not None and done.t_ms - t0 <= cfg["core_failover"]["rto_ms_max"]


@pytest.mark.case("TC-G-09")
def test_high_latency_no_loss(make_target, ev):
    t = make_target()
    t0 = t.now
    t.set_latency(2000)
    t.wait(5 * 60_000, step=100)
    islanded = t.first_status("ISOLATED", after=t0)
    ev.record(fault_cmd=faults.netem_delay("bh0", 2000))
    _tbd(ev, f"node {'islanded' if islanded else 'stayed HEALTHY'} with 2 s latency at 0% loss")


@pytest.mark.case("TC-G-10")
def test_both_edge_nodes_fail(make_target, ev):
    t = make_target()
    t0 = t.now
    t.power_off(t.standby)
    t.power_off(t.primary)
    t.wait(2000)
    alert = t.log.first("alert", after=t0, where=lambda e: e.data["priority"] == "P1")
    ev.record(p1_alert=alert.data["message"] if alert else None, vip_owner=t.vip_owner)
    ev.require_signoff("Tester checked the console for a coverage-gap display")
    assert alert is not None, "losing both edge nodes raised no P1 alert"
    _tbd(ev, "P1 alert raised; nothing takes over the region's sensors")


@pytest.mark.case("TC-G-11")
def test_both_regional_cores_fail(make_target, cfg, ev):
    t = make_target()
    start_s = t.now // 1000
    t0 = t.now
    t.core_outage("CORE-REGION-1")
    t.core_outage("CORE-REGION-2")
    t.wait(1000)                                     # 10 ms resolution while islanding is timed
    t.wait(10 * 60_000 - 1000, step=100)
    iso = t.first_status("ISOLATED", after=t0)
    rate = t.update_rate_hz(start_s + 1, t.now // 1000)
    ev.record(islanded_ms=iso.t_ms - t0 if iso else None, track_update_hz=rate,
              cause=iso and t.log.first("islanding_triggered", after=t0).data["cause"])
    ev.require_signoff("Tester ran the documented recovery procedure and it worked as written")
    assert iso is not None and iso.t_ms - t0 <= cfg["islanding"]["transition_ms_max"]
    assert rate >= cfg["baseline"]["track_update_hz"], "tracking stopped when both cores failed"


@pytest.mark.case("TC-G-12")
def test_disk_full_on_edge(make_target, cfg, ev):
    t = make_target()
    start_s = t.now // 1000
    t0 = t.now
    t.fill_disk(92)
    t.wait(1000)
    alarm = t.log.first("disk_alarm", after=t0)
    t.cut_backhaul()                                 # buffering now needs the disk
    t.wait(1000)
    t.fill_disk(100)
    t.wait(5000)
    drop = t.log.first("buffer_drop", after=t0)
    rate = t.update_rate_hz(start_s + 1, t.now // 1000)
    ev.record(alarm_at_pct=alarm.data["used_pct"] if alarm else None, dropped=t.dropped_events(),
              drop_policy=drop.data["policy"] if drop else None, track_update_hz=rate,
              fill_cmd=faults.fill_disk("/var/lib/nexus", 50))
    ev.notes.append("Drop policy is an open question; the simulator assumes DROP_NEWEST.")
    assert alarm is not None and alarm.t_ms < (drop.t_ms if drop else float("inf")), "no alarm before full"
    assert rate >= cfg["baseline"]["track_update_hz"], "tracking stopped when the disk filled"
    assert drop is not None, "full disk produced no logged drop policy"


@pytest.mark.case("TC-G-14")
def test_alerting_system_failure(make_target, ev):
    t = make_target()
    t0 = t.now
    t.stop_alert_service()
    t.remove_raft_members(["CORE-REGION-2", "CORE-REGION-3"])   # any P1 event
    t.wait(5000)
    lost = t.log.first("alert_undelivered", after=t0)
    watchdog = t.log.first("watchdog_alert", after=t0)
    ev.record(undelivered=bool(lost), watchdog_path=watchdog.data["path"] if watchdog else None,
              watchdog_ms=watchdog.t_ms - t0 if watchdog else None)
    ev.require_signoff("Tester saw the watchdog notice on the separate path")
    assert lost is not None
    assert watchdog is not None, "alert-service failure was not surfaced by a separate path"
