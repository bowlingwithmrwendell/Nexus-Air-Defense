"""Gap analysis: failures outside Section 4.

TC-G-01, G-07, G-09 and G-10 were TBD until the approved design decisions DD-01 to DD-04
(Design-Decisions.MD, folded into Architecture.MD). They are now real pass/fail tests.
"""
from __future__ import annotations

import pytest

from nexus_harness import faults
from nexus_harness.evidence import worst_case

HOUR = 3_600_000
MIN = 60_000


@pytest.mark.case("TC-G-01")
def test_breach_during_islanding(make_target, cfg, ev):
    """DD-01 fail closed: an isolated edge never accepts a login it cannot verify."""
    acc = cfg["access"]
    t = make_target()
    for p in ("op.ward", "op.chen"):
        assert t.edge_login(p) == "ALLOW"

    # Revoked while connected -> rejected at the edge in <= 1 s.
    t0 = t.now
    t.revoke_at_core("op.chen")
    t.wait(acc["revocation_to_edge_ms_max"])
    pushed = t.log.first("edge_revocation_applied", after=t0, where=lambda e: e.data["principal"] == "op.chen")
    assert pushed is not None and pushed.t_ms - t0 <= acc["revocation_to_edge_ms_max"]
    assert t.edge_login("op.chen") == "DENY"

    # Islanded: no cached login, pre-islanding session has no control.
    t.cut_backhaul()
    t.wait(500)
    assert t.edge_status == "ISOLATED"
    assert t.edge_control("op.ward") == "DENY", "a pre-islanding session kept control"
    t.revoke_at_core("op.ward")                      # the edge cannot hear this yet
    login = t.edge_login("op.ward")
    assert login == "DENY", "isolated edge accepted a login it could not verify"

    # Control needs the hardware card AND an on-site supervisor co-sign.
    one_person = {
        "no_cosign": t.edge_control_grant("op.ward", hw_token=True, cosigner=None),
        "no_card": t.edge_control_grant("op.ward", hw_token=False, cosigner="sup.okafor"),
        "self_cosign": t.edge_control_grant("sup.okafor", hw_token=True, cosigner="sup.okafor"),
        "cosigner_no_card": t.edge_control_grant("op.ward", hw_token=True, cosigner="sup.okafor",
                                                 cosigner_hw_token=False),
        "cosigner_not_supervisor": t.edge_control_grant("op.ward", hw_token=True, cosigner="op.chen"),
    }
    assert set(one_person.values()) == {"DENY"}, one_person
    assert t.edge_control("op.ward") == "DENY"
    granted = t.edge_control_grant("op.ward", hw_token=True, cosigner="sup.okafor", minutes=60)
    assert granted == "ALLOW"
    g0 = t.now
    assert t.edge_control("op.ward") == "ALLOW"      # the documented remaining exposure
    t.wait(acc["control_grant_minutes_max"] * MIN - MIN, step=1000)
    assert t.edge_control("op.ward") == "ALLOW"
    t.wait(MIN + 1000, step=1000)
    expired = t.edge_control("op.ward")
    assert expired == "DENY", "control grant outlived 15 minutes"

    # Reconnect: revocation list first, revoked sessions end in <= 1 s, actions flagged, P1.
    t_r = t.now
    t.restore_backhaul()
    t.wait(2000)
    applied = t.log.first("revocation_list_applied", after=t_r)
    rejoined = t.first_status("HEALTHY", after=t_r)
    ended = t.log.first("edge_revocation_applied", after=t_r, where=lambda e: e.data["principal"] == "op.ward")
    flagged = [a for a in t.audit_log() if "REVOKED_WHILE_ISOLATED" in a["threat_indicators"]]
    p1 = t.log.first("alert", after=t_r, where=lambda e: e.data["priority"] == "P1"
                     and "Security Operations" in e.data["audience"])
    ev.record(revocation_push_ms=pushed.t_ms - t0, isolated_login=login, one_person_attempts=one_person,
              grant_minutes=(t_r - g0) // MIN, revoked_session_end_ms=ended.t_ms - t_r if ended else None,
              flagged_actions=len(flagged), p1_alert=p1.data["message"] if p1 else None)
    ev.require_signoff("Tester repeated the two-person grant with real smart cards on the edge HSM")
    assert applied is not None and rejoined is not None and applied.t_ms <= rejoined.t_ms, \
        "telemetry replay / rejoin happened before the revocation list was applied"
    assert ended is not None and ended.t_ms - t_r <= acc["reconnect_revoke_ms_max"]
    assert t.edge_login("op.ward") == "DENY"
    assert flagged, "actions by a principal revoked while isolated were not flagged"
    assert p1 is not None, "no P1 alert to Security Operations for revoked-while-isolated actions"


@pytest.mark.case("TC-G-03")
def test_clock_sync_loss(make_target, cfg, ev):
    """HZ-1: a 2 s drift raises an alarm; islanding and replay stay ordered by sequence number
    while the edge clock jumps backwards and forwards (never by the clock)."""
    clk = cfg["clock"]
    t = make_target()
    t.stop_time_sync()
    t0 = t.now
    t.drift_clock(clk["drift_alarm_ms"] - 100)              # 1.9 s: not yet
    t.wait(2 * clk["check_every_ms"])
    assert t.log.first("clock_alarm", after=t0) is None, "alarm below 2 s"
    t.drift_clock(100)                                      # 2.0 s
    t1 = t.now
    t.wait(2 * clk["check_every_ms"])
    alarm = t.log.first("clock_alarm", after=t1)
    warning = t.log.first("alert", after=t1, where=lambda e: "clock" in e.data["message"]
                          and e.data.get("priority", e.data.get("level")) == "WARNING")
    assert alarm is not None and alarm.data["alarm"] == "CLOCK_DRIFT", "no alarm at 2 s"
    assert abs(alarm.data["offset_ms"]) >= clk["drift_alarm_ms"]
    assert alarm.t_ms - t1 <= 2 * clk["check_every_ms"]
    assert warning is not None, "the drift alarm reached no one"

    # Island, then step the clock back and forth while isolated and as the link comes back.
    t.cut_backhaul()
    t.wait(500)
    assert t.edge_status == "ISOLATED"
    steps = [-4_500, 3_000, -86_400_000, 86_400_000 + 1_000, -2_000]
    for step in steps:
        t.drift_clock(step)
        t.wait(700)
    buffered = t.buffered_events()
    t.restore_backhaul()
    t.drift_clock(-1_500)                                   # during the replay on rejoin
    t.wait(1000)
    check = t.telemetry_check()
    ev.record(alarm_after_ms=alarm.t_ms - t1, offset_ms=alarm.data["offset_ms"], steps_ms=steps,
              buffered_events=buffered, **check)
    assert t.edge_status == "HEALTHY"
    assert buffered > 0
    assert check["ordered"] and check["duplicates"] == 0 and not check["gaps"], \
        "replay was reordered, repeated or lost records while the clock jumped"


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
def test_predictor_false_positive(make_target, cfg, ev):
    """DD-02: a score alone never fails over; it asks a person instead."""
    rto = cfg["core_failover"]["rto_ms_max"]
    t = make_target()
    old = t.active_core
    t0 = t.now
    t.inject_predicted_score(0.9)                    # the core is healthy
    for _ in range(2):                               # 90 s in two waits (the services
        t.wait(45_000, step=50)                      # target allows 60 s per wait)                          # far past the 30 s sustain window
    started = t.log.first("core_failover_started", after=t0)
    caution = t.log.first("alert", after=t0, where=lambda e: e.data["priority"] == "CAUTION")
    held = [a for a in t.audit_log() if a["action"] == "CORE_FAILOVER_DECISION"
            and a["automated_response_taken"] == "HELD_FOR_OPERATOR"]
    assert started is None, "failover ran on an uncorroborated score"
    assert caution is not None and caution.data.get("action") == "FAIL_OVER_NOW", \
        "no Caution alert with a 'Fail over now' control"
    assert held, "the held decision was not written to the audit log"

    t1 = t.now
    t.operator_failover("sup.okafor")                # operator presses "Fail over now"
    t.wait(10_000, step=50)
    done = t.log.first("core_failover_complete", after=t1)
    ev.record(failover_on_score_alone=False, caution=caution.data["message"], held_decisions=len(held),
              operator_rto_ms=done.t_ms - t1 if done else None)
    assert done is not None and done.t_ms - t1 <= rto and t.active_core != old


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
def test_high_latency_no_loss(make_target, cfg, ev):
    """DD-03: > 250 ms for 1 s islands; 100-250 ms is DEGRADED; rejoin after 10 s at <= 100 ms."""
    isl = cfg["islanding"]

    # 2 s latency, 0 % loss -> ISOLATED within 1 s + 100 ms.
    t = make_target()
    t0 = t.now
    t.set_latency(2000)
    t.wait(2000)                                     # 10 ms resolution while islanding is timed
    t.wait(5 * MIN - 2000, step=100)
    iso = t.first_status("ISOLATED", after=t0)
    cause = t.log.first("islanding_triggered", after=t0)
    warning = t.log.first("alert", after=t0, where=lambda e: e.data["priority"] == "WARNING")
    assert iso is not None, "node stayed connected with 2 s latency at 0 % loss"
    assert iso.t_ms - t0 <= isl["latency_window_ms"] + isl["transition_ms_max"]
    assert cause.data["cause"] == "HIGH_LATENCY" and warning is not None

    # Recovers for < 10 s -> stays ISOLATED; for >= 10 s -> rejoins and replays in order.
    t.set_latency(4)
    t.wait(isl["rejoin_stable_ms"] - 1000)
    t.set_latency(2000)                              # flaps back before 10 s
    t.wait(500)
    stayed = t.edge_status
    t.set_latency(4)
    t_ok = t.now
    t.wait(isl["rejoin_stable_ms"] + 1000)
    back = t.first_status("HEALTHY", after=t_ok)
    check = t.telemetry_check()

    # 180 ms -> DEGRADED and Caution, not ISOLATED.
    t2 = make_target(seed=1)
    d0 = t2.now
    t2.set_latency(180)
    t2.wait(MIN, step=100)
    degraded = t2.first_status("DEGRADED", after=d0)
    caution = t2.log.first("alert", after=d0, where=lambda e: e.data["priority"] == "CAUTION")

    ev.record(islanded_ms=iso.t_ms - t0, stayed_isolated_on_short_recovery=stayed,
              rejoin_ms_after_recovery=back.t_ms - t_ok if back else None, **check,
              degraded_ms_at_180=degraded.t_ms - d0 if degraded else None,
              fault_cmd=faults.netem_delay("bh0", 2000))
    assert stayed == "ISOLATED", "edge bounced back before latency was stable for 10 s"
    assert back is not None and back.t_ms - t_ok >= isl["rejoin_stable_ms"]
    assert check["ordered"] and check["duplicates"] == 0 and not check["gaps"]
    assert degraded is not None and caution is not None
    assert t2.first_status("ISOLATED", after=d0) is None, "180 ms latency islanded the edge"


@pytest.mark.case("TC-G-10")
def test_both_edge_nodes_fail(make_target, cfg, ev):
    """DD-04 / Section 4.5: re-home to the paired neighbor, or declare NO COVERAGE."""
    dl = cfg["dual_edge_loss"]
    hz = cfg["baseline"]["track_update_hz"]

    def lose_both(t) -> int:
        t.power_off(t.standby)
        t0 = t.now
        t.power_off(t.primary)
        return t0

    # Neighbor healthy -> feeds live at the neighbor in <= 2 s.
    def rehome(i: int) -> float:
        t = make_target(seed=i)
        t0 = lose_both(t)
        t.wait(dl["rehome_ms_max"] + 1000)
        moved = t.log.first("sensors_rehomed", after=t0)
        assert moved is not None, "nothing took over the site's sensors"
        s0 = moved.t_ms // 1000 + 1
        t.wait(30_000, step=100)
        assert t.sector_coverage() == "REHOMED"
        assert t.update_rate_hz(s0, t.now // 1000) >= hz, "re-homed sensors are not live"
        assert t.log.first("alert", after=t0, where=lambda e: e.data["priority"] == "P1") is not None
        return moved.t_ms - t0

    worst_rehome, runs = worst_case(rehome)

    # Neighbor unavailable -> NO COVERAGE in <= 1 s; no stale tracks shown as live.
    t = make_target(seed=7)
    t.set_neighbor_available(False)
    t0 = lose_both(t)
    t.wait(dl["rehome_ms_max"] + dl["no_coverage_ms_max"] + 1000)
    lost = t.log.first("site_lost", after=t0)
    gap = t.log.first("coverage_gap", after=t0)
    warning = t.log.first("alert", after=t0, where=lambda e: e.data["priority"] == "WARNING")
    ev.record(worst_rehome_ms=worst_rehome, rehome_runs_ms=runs,
              no_coverage_ms=gap.t_ms - lost.t_ms if gap and lost else None,
              live_tracks_after_gap=t.tracks_shown_live())
    ev.require_signoff("Tester checked the console showed NO COVERAGE and stale tracks")
    assert worst_rehome <= dl["rehome_ms_max"]
    assert gap is not None and lost is not None and gap.t_ms - lost.t_ms <= dl["no_coverage_ms_max"]
    assert gap.t_ms - t0 <= dl["rehome_ms_max"] + dl["no_coverage_ms_max"]
    assert t.sector_coverage() == "NO_COVERAGE" and warning is not None
    assert t.tracks_shown_live() == 0, "stale tracks still shown as live"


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
