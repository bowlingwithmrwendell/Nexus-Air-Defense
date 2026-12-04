"""HZ-5 (#384; TC-G-13): HSM failure on the real edge pair (services target only).

Each host has its own SoftHSM2 token here (a throwaway per test, fresh random PIN, never
printed), holding a copy of the site's heartbeat key as the key ceremony would (ADR-008). The
harness pulls a host's token out of the library's token directory while the host runs, as a
technician pulls the HSM on staging (the manual half of TC-G-13: run sheet from the catalog).

What must hold:
- a removed key store makes the host untrusted: it stops signing and sealing, says so (event,
  audit, P1 Warning to Security Operations and the ATC Shift Supervisors) and stands down;
- a primary that stands down is failed over within N-7's budget (3 missed heartbeats, then
  takeover <= 150 ms), fenced first (N-8);
- a standby without its key store never takes the site, and the store coming back does not
  make it trusted again;
- a host whose key store is still missing is not re-admitted; with it back, it is;
- nothing falls back to a key in memory or on disk; the PIN appears in no event or log.

Synthetic traffic only (G-2 R-3).
"""
from __future__ import annotations

import pytest

from nexus_harness import schemas
from nexus_harness.services import NODE_A, NODE_B, ServicesTarget
from nexus_harness.target import Unsupported

SEED, COUNT = 17, 12
P1_AUDIENCE = ["Security Operations", "ATC Shift Supervisors"]


def start() -> ServicesTarget:
    try:
        t = ServicesTarget(cluster=True, own_key_stores=True)
    except Unsupported as exc:
        pytest.skip(f"N+1 pair with own key stores not available: {exc}")
    if "keystore_trust" not in t.capabilities("nexus-edge"):
        t.close()
        pytest.skip("edge built without HZ-5")
    return t


@pytest.fixture
def pair():
    t = start()
    yield t
    t.close()


def feed(t, scans):
    for k in scans:
        r = t.ingest_at(t.vip_owner, SEED, COUNT, float(k))
        assert r.get("refused_blocks", 0) == 0 and "refused" not in r, r


def in_step(t, timeout_ms=2000):
    """Waits until the standby holds exactly what the primary holds, and returns that state.

    Comparing the frame counts alone is too early: inputs still in the primary's replication
    queue are not counted as written yet (#459, the same race as #458 and HZ-4's test). So the
    two hosts' tracks are read again until they match, as HZ-4 does; if they never do within the
    timeout, the standby really is behind and the test fails.
    """
    for _ in range(timeout_ms // 10):
        p, s = t.cluster_status(t.primary), t.cluster_status(t.standby)
        if s["rep_applied"] >= p["rep_written"] > 0:
            held = state(t, t.primary)
            if held == state(t, t.standby):
                return held
        t.wait(10)
    raise AssertionError("standby not in step with the primary")


def watch(t, ms):
    """Waits in small steps, so a host's events are read before its BMC powers it off."""
    for _ in range(ms // 10):
        t.wait(10)


def state(t, node):
    return {tr["id"]: tr for tr in t.track_state_of(node)}


def untrusted_said(t, node, t0):
    """The host's own word that its key store failed: event, audit record and P1 Warning."""
    failed = t.log.first("keystore_failed", after=t0, where=lambda e: e.source == node)
    assert failed is not None, f"{node} did not say its key store failed"
    audits = [e.data["payload"] for e in t.log.select("audit", after=t0, source=node)
              if e.data["payload"]["action"] == "KEYSTORE_HEALTH"]
    assert len(audits) == 1, "one audit record"
    assert schemas.errors("security.audit.v1", audits[0]) == []
    assert audits[0]["decision"] == "QUARANTINE"
    assert audits[0]["threat_indicators"][0] == "KEYSTORE_FAILED"
    alerts = [e.data for e in t.log.select("alert", after=t0, source=node)
              if "key store failed" in e.data["message"]]
    assert len(alerts) == 1, "one alert, not one per failed call"
    assert alerts[0]["level"] == "WARNING" and alerts[0]["priority"] == "P1"
    assert alerts[0]["audience"] == P1_AUDIENCE
    return failed, alerts[0]


@pytest.mark.case("TC-G-13")
def test_a_removed_key_store_fails_the_primary_over(cfg, ev):
    n2 = cfg["n_plus_1"]
    runs = []
    for _ in range(3):                        # plan exit criteria: 3 runs, worst reported
        t = start()
        try:
            feed(t, range(4))
            before = in_step(t)
            t0 = t.now
            t.remove_key_store(NODE_A)
            watch(t, 600)
            failed, alert = untrusted_said(t, NODE_A, t0)
            assert failed.data["during"] == "heartbeat or replication tag"
            assert "primary stood down; the standby takes over" in alert["message"]
            down = t.log.first("stood_down", after=t0, where=lambda e: e.source == NODE_A)
            assert down is not None and down.data["role"] == "primary"
            # N-7's budget: detected at the 3rd missed heartbeat, takeover within 150 ms of it.
            det = t.log.first("failure_detected", after=t0)
            take = t.log.first("takeover", after=t0)
            assert det is not None and take is not None, "no failover"
            assert det.data["last_heartbeat_ms"] <= failed.t_ms, "a heartbeat signed after the failure"
            detect_ms = det.t_ms - det.data["last_heartbeat_ms"]
            # Recorded before the checks, so a run over budget still leaves its numbers.
            runs.append({"noticed_ms": failed.t_ms - t0, "detected_ms_after_last_heartbeat": detect_ms,
                         "takeover_ms": take.t_ms - det.t_ms, "fault_to_takeover_ms": take.t_ms - t0,
                         "reason": failed.data["reason"]})
            ev.record(runs=runs)
            assert detect_ms == n2["heartbeat_interval_ms"] * n2["missed_heartbeats"]
            steps = [(e.t_ms - det.t_ms, e.kind) for e in t.log.select(after=det.t_ms - 1, source=NODE_B)
                     if e.t_ms <= take.t_ms]
            assert take.t_ms - det.t_ms <= n2["takeover_ms_max"], steps
            # Fenced before the takeover (N-8), and the same tracks carry on.
            assert t.role(NODE_A) == "off" and t.fenced(NODE_A) and t.vip_owner == NODE_B
            assert state(t, NODE_B) == before
        finally:
            t.close()
    worst = max(r["takeover_ms"] for r in runs)
    ev.record(runs=runs, worst_takeover_ms=worst, budget_ms=n2["takeover_ms_max"])
    assert worst <= n2["takeover_ms_max"]


@pytest.mark.case("TC-G-13")
def test_a_standby_without_its_key_store_stands_down_for_good(pair):
    feed(pair, range(3))
    in_step(pair)
    t0 = pair.now
    pair.remove_key_store(NODE_B)
    watch(pair, 300)
    _, alert = untrusted_said(pair, NODE_B, t0)
    assert "it will not take over" in alert["message"]
    st = pair.cluster_status(NODE_B)
    assert st["role"] == "failed" and st["trusted"] is False
    # The key store coming back does not make the host trusted again: only a person's
    # controlled return does (N-8), which checks the key store afresh.
    pair.restore_key_store(NODE_B)
    watch(pair, 200)
    assert pair.trust_status(NODE_B)["trusted"] is False


@pytest.mark.case("TC-G-13")
def test_a_standby_without_its_key_store_never_takes_the_site(pair, ev):
    # Only the outcome is checked here (no takeover, no fence, the primary keeps the site),
    # so a bug anywhere in the standby's guards fails this test on the takeover itself.
    feed(pair, range(3))
    in_step(pair)
    t0 = pair.now

    def never_taken_over():
        # Counted from the moment its key store was pulled: refused heartbeats must not look
        # like a dead primary either.
        assert pair.log.first("takeover", after=t0) is None, "an untrusted standby took the site"
        assert pair.bmc_requests() == [], "an untrusted standby asked the BMC to fence the primary"
        assert pair.vip_owner == NODE_A and not pair.fenced(NODE_A)

    pair.remove_key_store(NODE_B)
    watch(pair, 300)
    never_taken_over()
    pair.restore_key_store(NODE_B)            # even with its key store back
    watch(pair, 200)
    never_taken_over()
    # The primary then fails: the untrusted standby does not fence it or take the site.
    pair.suppress_heartbeats(NODE_A)
    watch(pair, 500)
    never_taken_over()
    ev.record(standby_untrusted=True, takeovers=0, fence_requests=0)


@pytest.mark.case("TC-G-13")
def test_an_untrusted_primary_signs_nothing_more(pair):
    # The BMC does not answer, so the failed primary stays up (no fence, no takeover: N-8):
    # it must stay silent rather than sign with anything but its key store.
    pair.bmc_fault("silent")
    t0 = pair.now
    pair.remove_key_store(NODE_A)
    watch(pair, 200)
    untrusted_said(pair, NODE_A, t0)
    sent = pair.cluster_status(NODE_A)["heartbeats_sent"]
    pair.restore_key_store(NODE_A)            # even with the store back
    watch(pair, 300)
    st = pair.cluster_status(NODE_A)
    assert st["heartbeats_sent"] == sent, "the untrusted host went on signing heartbeats"
    assert st["role"] == "failed" and st["trusted"] is False
    assert pair.trust_status(NODE_A) == {"trusted": False, "key_store": "FAILED",
                                         "reason": "KEYSTORE_ERROR",
                                         "during": "heartbeat or replication tag"}
    refused = pair.log.first("takeover_refused", after=t0)
    assert refused is not None and refused.data["reason"] == "FENCE_FAILED"


def test_the_pin_and_keys_appear_nowhere(pair):
    pins = {pair.key_store_pin(NODE_A), pair.key_store_pin(NODE_B)}
    feed(pair, range(2))
    t0 = pair.now
    pair.remove_key_store(NODE_A)
    watch(pair, 600)
    assert pair.log.first("takeover", after=t0) is not None
    texts = [f"{e.kind} {e.data!r}" for e in pair.log.select()]
    pair.close()
    texts += [pair.service_stderr(NODE_A), pair.service_stderr(NODE_B)]
    blob = "\n".join(texts)
    # Booleans only, so a failure never prints what it found.
    leaked = any(p in blob for p in pins)
    assert not leaked, "a key store PIN appears in an event or a log"
    said = "keystore_failed" in blob
    assert said, "the failure was not reported (so the scan above proves nothing)"


def test_a_host_whose_key_store_is_still_missing_is_not_readmitted(pair):
    feed(pair, range(3))
    pair.remove_key_store(NODE_A)
    watch(pair, 600)
    assert pair.role(NODE_A) == "off" and pair.vip_owner == NODE_B
    t0 = pair.now
    assert pair.readmit(NODE_A) is False
    failed = pair.log.first("keystore_failed", after=t0, where=lambda e: e.source == NODE_A)
    assert failed is not None and failed.data["during"] == "start"
    assert failed.data["reason"] == "TOKEN_NOT_FOUND"
    login = [e.data["payload"] for e in pair.log.select("audit", after=t0, source=NODE_A)
             if e.data["payload"]["action"] == "KEYSTORE_LOGIN"]
    assert login and login[0]["threat_indicators"] == ["TOKEN_NOT_FOUND"]
    assert pair.fenced(NODE_A) and pair.vip_owner == NODE_B
    # The technician powers it down, refits the same key store, and a person re-admits it.
    pair.power_off(NODE_A)
    pair.restore_key_store(NODE_A)
    assert pair.readmit(NODE_A) is True
    st = pair.cluster_status(NODE_A)
    assert st["role"] == "standby" and st["trusted"] is True and not pair.fenced(NODE_A)
    assert pair.vip_owner == NODE_B
