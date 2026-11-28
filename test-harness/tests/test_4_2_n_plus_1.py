"""Section 4.2 Regional Edge Cluster N+1 Failover."""
from __future__ import annotations

import pytest

from nexus_harness import faults
from nexus_harness.evidence import worst_case
from nexus_harness.schemas import assert_valid

BMC_HOST = "bmc-edge-us-sw-04"  # staging BMC address; set per site


def _failover(t, how: str) -> tuple[int, int, int]:
    """Fail the primary; return (reference time, detection time, takeover time).

    The reference is the last heartbeat received for heartbeat/power faults, and the fault
    time for an attestation failure (which needs no missed heartbeats to detect).
    """
    node = t.primary
    t0 = t.now
    {"heartbeats": t.suppress_heartbeats, "power": t.power_off,
     "attestation": t.fail_attestation}[how](node)
    # Read after the fault, so on a real-time target no heartbeat lands between reading and
    # faulting (N-7 correction; on the simulator no time passes, so the value is the same).
    last_hb = t.last_heartbeat_ms() if how != "attestation" else None
    t.wait(1000)
    det = t.log.first("failure_detected", after=t0)
    take = t.log.first("takeover", after=t0)
    assert take is not None, f"no failover after {how} fault"
    det_t = det.t_ms if det else take.t_ms
    return (last_hb if last_hb is not None else t0), det_t, take.t_ms


@pytest.mark.case("TC-4.2-01")
def test_failover_on_missed_heartbeats(make_target, cfg, ev):
    n2 = cfg["n_plus_1"]
    detect_after = n2["heartbeat_interval_ms"] * n2["missed_heartbeats"]
    detections = []

    def run(i: int) -> float:
        t = make_target(seed=i)
        old = t.primary
        last_hb, det, take = _failover(t, "heartbeats")
        detections.append(det - last_hb)
        assert t.vip_owner != old
        return take - det

    worst, runs = worst_case(run)
    ev.record(detection_ms_after_last_heartbeat=detections, takeover_ms=runs, worst_takeover_ms=worst)
    assert all(d == detect_after for d in detections), "detection was not at the 3rd missed heartbeat"
    assert worst <= n2["takeover_ms_max"]


@pytest.mark.case("TC-4.2-02")
def test_no_failover_on_two_misses(make_target, ev):
    t = make_target()
    owner = t.primary
    t0 = t.now
    t.drop_heartbeats(owner, 2)
    t.wait(1000)
    warnings = t.log.select("heartbeat_missed", after=t0)
    ev.record(warnings=[w.data["misses"] for w in warnings])
    assert t.log.first("takeover", after=t0) is None
    assert t.vip_owner == owner
    assert warnings, "missed heartbeats were not logged as warnings"


@pytest.mark.case("TC-4.2-03")
def test_failover_on_attestation_failure(make_target, cfg, ev):
    def run(i: int) -> float:
        t = make_target(seed=i)
        t0, _, take = _failover(t, "attestation")
        audit = t.log.select("audit", after=t0)[-1].data["payload"]
        assert_valid("security.audit.v1", audit)
        assert "HSM_ATTESTATION_FAILED" in audit["threat_indicators"]
        return take - t0

    worst, runs = worst_case(run)
    ev.record(worst_ms=worst, runs_ms=runs)
    assert worst <= cfg["n_plus_1"]["takeover_ms_max"]


@pytest.mark.case("TC-4.2-04")
def test_hard_power_loss(make_target, cfg, ev):
    def run(i: int) -> float:
        t = make_target(seed=i)
        _, det, take = _failover(t, "power")
        return take - det

    worst, runs = worst_case(run)
    ev.record(worst_takeover_ms=worst, runs_ms=runs, fault_cmd=faults.bmc_power_off(BMC_HOST))
    ev.require_signoff("Primary host confirmed powered off in the BMC console",
                       "No one intervened manually during takeover")
    assert worst <= cfg["n_plus_1"]["takeover_ms_max"]


@pytest.mark.case("TC-4.2-05")
def test_state_continuity(make_target, cfg, ev):
    t = make_target()
    assert t.tracks == cfg["baseline"]["concurrent_tracks"]
    before = t.track_ids()
    _failover(t, "heartbeats")
    t.wait(2000)
    after = t.track_ids()
    check = t.telemetry_check()
    ev.record(tracks_before=len(before), tracks_after=len(after),
              dropped=len(before - after), added=len(after - before), **check)
    assert before == after
    assert check["ordered"] and check["duplicates"] == 0 and not check["gaps"]


@pytest.mark.case("TC-4.2-06")
def test_fencing(make_target, ev):
    t = make_target()
    old = t.primary
    _failover(t, "heartbeats")
    t.resume_heartbeats(old)                         # failed primary's services come back
    reclaimed = t.restart_services(old)
    t.wait(1000)
    ev.record(reclaim_allowed=reclaimed, vip_owner=t.vip_owner)
    ev.require_signoff("BMC console shows the old primary fenced")
    assert not reclaimed
    assert t.vip_owner != old
    assert t.log.first("vip_claim_rejected") is not None


@pytest.mark.case("TC-4.2-07")
def test_controlled_return(make_target, ev):
    t = make_target()
    old = t.primary
    _failover(t, "attestation")
    new = t.vip_owner
    refused = not t.readmit(old)                     # still failing attestation
    t.restore_attestation(old)                       # fault cleared
    t_readmit = t.now
    readmitted = t.readmit(old)
    t.wait(3000)
    rate = t.update_rate_hz(t_readmit // 1000 + 1, t.now // 1000)
    ev.record(refused_while_failing=refused, readmitted=readmitted, role=t.role(old), track_update_hz=rate)
    ev.require_signoff("Tester approved the re-admit step")
    assert refused and readmitted
    assert t.role(old) == "standby" and t.vip_owner == new
    assert rate >= 10


@pytest.mark.case("TC-4.2-08")
def test_standby_also_unhealthy(make_target, ev):
    t = make_target()
    t0 = t.now
    t.degrade(t.standby)
    t.suppress_heartbeats(t.primary)
    t.wait(1000)
    refused = t.log.first("takeover_refused", after=t0)
    alert = t.log.first("alert", after=t0, where=lambda e: e.data["priority"] == "P1")
    ev.record(takeover_refused=bool(refused), p1_alert=alert.data["message"] if alert else None)
    ev.notes.append("Fallback behavior is an open question in the plan; only the P1 alert is checked.")
    ev.require_signoff("Tester confirmed which fallback ran", "P1 alert seen on consoles")
    assert refused is not None
    assert alert is not None
