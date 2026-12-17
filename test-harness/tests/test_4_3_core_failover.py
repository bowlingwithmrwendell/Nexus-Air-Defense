"""Section 4.3 Multi-Region Command Core Failover."""
from __future__ import annotations

import pytest

from nexus_harness.evidence import worst_case


def _rto(t, t0: int) -> int | None:
    done = t.log.first("core_failover_complete", after=t0)
    return done.t_ms - t0 if done else None


@pytest.mark.case("TC-4.3-01")
def test_full_site_outage(make_target, cfg, ev):
    def run(i: int) -> float:
        t = make_target(seed=i)
        old = t.active_core
        t0 = t.now
        t.core_outage()
        t.wait(10_000, step=50)
        rto = _rto(t, t0)
        assert rto is not None, "core failover never completed"
        assert t.sessions_on() != old
        return rto

    worst, runs = worst_case(run)
    ev.record(worst_rto_ms=worst, runs_ms=runs, limit_ms=cfg["core_failover"]["rto_ms_max"])
    ev.require_signoff("Tester watched an operator console through the switch")
    assert worst <= cfg["core_failover"]["rto_ms_max"]


@pytest.mark.case("TC-4.3-02")
def test_zero_data_loss(make_target, cfg, ev):
    t = make_target()
    acked = 0
    for i in range(400):
        acked += t.core_write(25)
        if i == 200:
            t.core_outage()                          # fail the core mid-write
        t.wait(10)
    t.wait(5000, step=50)
    for _ in range(100):
        acked += t.core_write(25)
        t.wait(10)
    lost = t.lost_acknowledged_writes()
    ev.record(acknowledged=acked, lost=lost, rejected_during_switch=len(t.log.select("write_rejected")))
    assert lost <= cfg["core_failover"]["rpo_writes_lost_max"]


@pytest.mark.case("TC-4.3-03")
def test_predictive_trigger(make_target, cfg, ev):
    """A sustained score > 0.85, corroborated by a health signal, starts proactive failover."""
    cf = cfg["core_failover"]
    t = make_target()
    t0 = t.now
    t.inject_predicted_score(0.86)
    t.raise_core_metric(None, "cpu_utilization_pct", 95)       # independent corroboration
    for _ in range(2):                               # 90 s in two waits (the services
        t.wait(45_000, step=50)                      # target allows 60 s per wait)
    started = t.log.first("core_failover_started", after=t0)
    evals = t.log.select("predictor_eval", after=t0)
    decision = next((a for a in t.audit_log() if a["action"] == "CORE_FAILOVER_DECISION"
                     and a["decision"] == "ALLOW"), None)
    ev.record(cause=started.data["cause"] if started else None, rto_ms=_rto(t, started.t_ms) if started else None,
              evaluations_before_failover=len(evals))
    assert started is not None and "0.86" in started.data["cause"] and "corroborated_by=" in started.data["cause"]
    assert started.t_ms - evals[0].t_ms >= cf["predicted_sustain_ms_min"], "failed over before 30 s sustained"
    assert len(evals) >= cf["predicted_sustain_evaluations"]
    assert decision is not None, "score-based failover was not written to the audit log"
    assert _rto(t, started.t_ms) <= cf["rto_ms_max"]


@pytest.mark.case("TC-4.3-04")
def test_predictive_threshold_boundary(make_target, ev):
    t = make_target()
    t0 = t.now
    for score in (0.85, 0.84):
        t.inject_predicted_score(score)
        t.wait(6000, step=50)
    ev.record(failovers=len(t.log.select("core_failover_started", after=t0)))
    assert t.log.first("core_failover_started", after=t0) is None


@pytest.mark.case("TC-4.3-05")
def test_degradation_trigger(make_target, cfg, ev):
    """4.3 degraded core: one of three consensus nodes lost > 5 s, or commit latency > 50 ms for 10 s."""
    cf = cfg["core_failover"]
    eval_slack = 100                                         # monitor resolution plus margin

    # Below the thresholds: never fails over.
    t = make_target()
    t0 = t.now
    t.fail_core_node()
    t.wait(cf["degraded_node_loss_ms"] - 100)                # node back after 4.9 s
    t.restore_core_node()
    t.set_commit_latency(None, cf["degraded_commit_latency_ms"])          # exactly 50 ms: not "above"
    t.wait(20_000, step=50)
    t.set_commit_latency(None, cf["degraded_commit_latency_ms"] + 10)     # 60 ms, but only 9 s
    t.wait(cf["degraded_commit_window_ms"] - 1000, step=50)
    t.set_commit_latency(None, 8)
    t.wait(10_000, step=50)
    below = len(t.log.select("core_failover_started", after=t0))

    def run(i: int, fault: str) -> tuple[float, float]:
        t = make_target(seed=i)
        old = t.active_core
        t0 = t.now
        if fault == "node":
            t.fail_core_node()
            threshold = cf["degraded_node_loss_ms"]
        else:
            t.set_commit_latency(None, cf["degraded_commit_latency_ms"] + 10)
            threshold = cf["degraded_commit_window_ms"]
        t.wait(threshold + 10_000, step=10)
        started = t.log.first("core_failover_started", after=t0)
        assert started is not None, f"{fault}: degraded core never failed over"
        assert "CORE_DEGRADED" in started.data["cause"]
        assert threshold <= started.t_ms - t0 <= threshold + eval_slack, \
            f"{fault}: failover at {started.t_ms - t0} ms, threshold {threshold} ms"
        assert t.active_core != old
        return started.t_ms - t0, _rto(t, started.t_ms)

    node = [run(i, "node") for i in range(cfg["run"]["repetitions"])]
    commit = [run(i, "commit") for i in range(cfg["run"]["repetitions"])]
    worst_rto = max(r for _, r in node + commit)
    ev.record(failovers_below_threshold=below, node_loss_trigger_ms=[d for d, _ in node],
              commit_latency_trigger_ms=[d for d, _ in commit], worst_rto_ms=worst_rto)
    assert below == 0, "failed over below the documented degradation threshold"
    assert worst_rto <= cf["rto_ms_max"]


@pytest.mark.case("TC-4.3-07")
def test_raft_quorum_loss(make_target, ev):
    t = make_target()
    t0 = t.now
    t.remove_raft_members(["CORE-REGION-2", "CORE-REGION-3"])
    acked = t.core_write(10)
    rejected = t.log.first("write_rejected", after=t0)
    alert = t.log.first("alert", after=t0, where=lambda e: e.data["priority"] == "P1")
    ev.record(acked_after_quorum_loss=acked, reason=rejected.data["reason"] if rejected else None)
    assert acked == 0
    assert rejected is not None and rejected.data["reason"] == "NO_QUORUM"
    assert alert is not None


@pytest.mark.case("TC-4.3-08")
def test_failback(make_target, ev):
    t = make_target()
    original = t.active_core
    t.core_outage()
    t.wait(6000, step=50)
    assert t.active_core != original
    t.core_write(500)                                # writes land while the original is down

    early = t.core_failback()                        # must be refused: not resynced yet
    t.core_restore(original)
    resync = t.log.first("core_resynced", where=lambda e: e.source == original)
    t0 = t.now
    accepted = t.core_failback()
    t.wait(6000, step=50)
    done = t.log.first("core_failover_complete", after=t0)
    ev.record(refused_before_resync=not early, copied_writes=resync.data["copied_writes"],
              missing_after_resync=resync.data["missing_after"], failback_ms=done.t_ms - t0 if done else None)
    ev.require_signoff("Tester approved and watched the controlled failback")
    assert not early, "failback allowed before the original core resynced"
    assert resync.data["missing_after"] == 0
    # SP-7 (#467): on failure, show what both cores did, so a CI run explains itself.
    timeline = "\n".join(
        f"{e.t_ms - t0:+7d} ms  {e.source:<7} {e.kind:<24} {e.data}"
        for e in t.log.select(after=t0 - 1000)
        if e.kind.startswith("core_") or e.kind == "alert"
    )
    assert accepted and done is not None and t.active_core == original, (
        f"active core {t.active_core}, expected {original}. Timeline (ms from failback):\n{timeline}"
    )
    assert done.t_ms > resync.t_ms, "traffic moved before resync finished"
    assert t.lost_acknowledged_writes() == 0
