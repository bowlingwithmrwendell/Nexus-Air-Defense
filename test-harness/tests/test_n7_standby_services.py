"""N-7 (#209): the N+1 standby on the real edge service (services target only).

TC-4.2-01 to TC-4.2-04 run in test_4_2_n_plus_1.py against these same two processes. These
tests cover what the plan cases leave to the story: state continuity with live traffic (the
5,000-track TC-4.2-05 replay is N-9), sensor input only at the virtual IP's owner, forged
and replayed heartbeats, a primary that loses the address, and an unhealthy standby.

Synthetic traffic only (G-2 R-3). The heartbeat key is made in the CI throwaway key store.
"""
from __future__ import annotations

import os
import socket
import time

import pytest

from nexus_harness import schemas
from nexus_harness.services import NODE_A, NODE_B, ServicesTarget
from nexus_harness.target import Unsupported

SEED, COUNT = 11, 25


@pytest.fixture
def pair():
    try:
        t = ServicesTarget(cluster=True)
    except Unsupported as exc:
        pytest.skip(f"N+1 pair not available: {exc}")
    yield t
    t.close()


def feed(t, scans, node=None):
    for k in scans:
        r = t.ingest_at(node or t.vip_owner, SEED, COUNT, float(k))
        assert r.get("refused_blocks", 0) == 0 and "refused" not in r, r


def in_step(t, timeout_s=2.0):
    """Waits until the standby has applied every frame the primary has written."""
    end = time.monotonic() + timeout_s
    while time.monotonic() < end:
        p, s = t.cluster_status(t.primary), t.cluster_status(t.standby)
        if s["rep_applied"] >= p["rep_written"] > 0:
            return
        time.sleep(0.005)
    raise AssertionError(f"standby not in step: {s['rep_applied']} of {p['rep_written']}")


def state(t, node):
    return {tr["id"]: tr for tr in t.track_state_of(node)}


def same_state(t, timeout_s=2.0):
    """The primary's tracks, once the standby holds exactly the same (#458).

    `in_step` compares counts of frames *written*; the primary's replication queue can still
    hold the last inputs at that moment, so the standby can be a frame behind when the states
    are read. Read both again until they match. A standby that never matches within the bound
    (a frame lost, or applied differently) still fails, with how many tracks differ.
    """
    in_step(t, timeout_s)
    end = time.monotonic() + timeout_s
    while True:
        a, b = state(t, t.primary), state(t, t.standby)
        if a == b:
            return a
        if time.monotonic() > end:
            diff = sorted(i for i in set(a) | set(b) if a.get(i) != b.get(i))
            raise AssertionError(f"standby differs from the primary after {timeout_s} s: "
                                 f"{len(diff)} of {len(a)} tracks (ids {diff[:10]})")
        time.sleep(0.01)


def fail_over(t):
    old = t.primary
    t0 = t.now
    t.suppress_heartbeats(old)
    t.wait(600)
    take = t.log.first("takeover", after=t0)
    assert take is not None and t.vip_owner != old
    return old, take


def test_standby_holds_exactly_what_the_primary_holds(pair):
    feed(pair, range(6))
    # Same IDs, and the same estimates to the last bit (the same inputs through the same code).
    a = same_state(pair)
    assert len(a) == COUNT


def test_same_tracks_continue_after_takeover(pair):
    feed(pair, range(6))
    before = same_state(pair)
    old, take = fail_over(pair)
    new = pair.vip_owner
    assert take.data["replicated"] > 0
    assert pair.log.first("replication_gap") is None
    after = state(pair, new)
    assert after == before, "the new primary's tracks differ from the old primary's"
    # Tracking carries on at the new primary: the same IDs move on, none added, none lost.
    feed(pair, range(6, 9))
    moved = state(pair, new)
    assert set(moved) == set(before)
    assert all(moved[i]["hits"] > before[i]["hits"] for i in before)
    assert len(pair.track_ids()) == COUNT


def test_standby_follows_the_primarys_clock_too(pair):
    # Tracks go stale on the primary's ticks (6 s without a report); the standby's copy must
    # go stale with them, from the replicated ticks, not on a clock of its own.
    feed(pair, range(3))
    pair.wait(6500)
    a = same_state(pair)
    assert a and all(tr["stale"] for tr in a.values())


def test_standby_raises_none_of_the_primarys_events(pair):
    feed(pair, range(4))
    t0 = pair.now
    r = pair.ingest_spoof(seed=SEED, count=COUNT, index=0, t_s=4.0, d_north=5.0)
    assert r["accepted"] == 1
    in_step(pair)
    pair.wait(20)
    flags = pair.log.select("track_flagged", after=t0)
    assert [f.source for f in flags] == [NODE_A], "one flag, raised once, by the primary"
    assert not [e for e in pair.log.select(after=t0, source=NODE_B)
                if e.kind in ("track_flagged", "alert", "ingest_refused", "track_stale")]
    same_state(pair)


def test_only_the_virtual_ip_owner_takes_sensor_input(pair):
    r = pair.ingest_at(pair.standby, SEED, COUNT, 0.0)
    assert r["refused"] == "NOT_VIP_OWNER" and r["accepted"] == 0
    pair.wait(20)
    refused = pair.log.first("ingest_refused", where=lambda e: e.data["reason"] == "NOT_VIP_OWNER")
    assert refused is not None and refused.source == NODE_B
    # After takeover the old primary is fenced (N-8: powered off by its BMC), so it takes
    # nothing; the new primary does.
    feed(pair, range(2))
    old, _ = fail_over(pair)
    assert pair.role(old) == "off" and pair.fenced(old)
    feed(pair, [3])


def test_every_takeover_is_logged_alerted_and_audited(pair):
    t0 = pair.now
    old, take = fail_over(pair)
    new = pair.vip_owner
    assert take.source == new and take.data["from"] == old and take.data["cause"] == "MISSED_HEARTBEATS"
    alert = pair.log.first("alert", after=t0, where=lambda e: "failover" in e.data["message"])
    assert alert is not None and alert.data["level"] == "WARNING" and alert.source == new
    audits = [e.data["payload"] for e in pair.log.select("audit", after=t0)
              if e.data["payload"]["action"] == "EDGE_FAILOVER"]
    assert len(audits) == 1
    assert schemas.errors("security.audit.v1", audits[0]) == []
    assert audits[0]["threat_indicators"] == ["HEARTBEAT_LOST"]
    # And in the new primary's hash-chained security log (A-9), which checks out end to end.
    log = pair.security_log()                    # through the virtual IP: now host B
    assert log["verified"], log
    assert log["records"] == len(pair.log.select("audit", source=new)), log


def _spray(port, datagrams, seconds):
    end = time.monotonic() + seconds
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sk:
        while time.monotonic() < end:
            for d in datagrams:
                sk.sendto(d, ("127.0.0.1", port))
            time.sleep(0.01)


def test_forged_heartbeats_do_not_keep_a_dead_primary_alive(pair):
    good = pair.last_heartbeat_wire(NODE_A)
    forged = bytearray(good)
    forged[12] ^= 0x01                        # a later send time, same tag: tag fails
    junk = os.urandom(len(good))
    t0 = pair.now
    pair.suppress_heartbeats(NODE_A)
    last = pair.last_heartbeat_ms()
    _spray(pair.heartbeat_port(NODE_B), [bytes(forged), junk], 0.4)
    pair.wait(100)
    det = pair.log.first("failure_detected", after=t0)
    assert det is not None and det.t_ms - last == 150, "forged heartbeats delayed detection"
    reasons = {e.data["reason"] for e in pair.log.select("heartbeat_refused", after=t0)}
    assert {"HEARTBEAT_BAD_TAG", "HEARTBEAT_MALFORMED"} <= reasons
    denied = [e.data["payload"] for e in pair.log.select("audit", after=t0)
              if e.data["payload"]["action"] == "HEARTBEAT_RECEIVE"]
    assert denied and denied[0]["decision"] == "DENY"
    # One Warning, not one per packet.
    warns = [a for a in pair.log.select("alert", after=t0) if "heartbeat refused" in a.data["message"]]
    assert len(warns) == 1


def test_replayed_heartbeats_do_not_keep_a_dead_primary_alive(pair):
    pair.wait(200)
    t0 = pair.now
    pair.suppress_heartbeats(NODE_A)
    recorded = pair.last_heartbeat_wire(NODE_A)   # a genuine heartbeat, already received
    last = pair.last_heartbeat_ms()
    _spray(pair.heartbeat_port(NODE_B), [recorded], 0.4)
    pair.wait(100)
    det = pair.log.first("failure_detected", after=t0)
    assert det is not None and det.t_ms - last == 150
    assert {e.data["reason"] for e in pair.log.select("heartbeat_refused", after=t0)} == {"HEARTBEAT_REPLAY"}


def test_two_misses_with_traffic_change_nothing(pair):
    feed(pair, range(3))
    t0 = pair.now
    pair.drop_heartbeats(NODE_A, 2)
    pair.wait(400)
    assert pair.log.first("takeover", after=t0) is None and pair.vip_owner == NODE_A
    assert [e.data["misses"] for e in pair.log.select("heartbeat_missed", after=t0)] == [1, 2]
    feed(pair, [3])
    same_state(pair)


def test_a_late_heartbeat_within_the_grace_is_not_a_miss(pair):
    # Jitter on the heartbeat path (5 ms here, inside the 20 ms grace) is not a missed
    # heartbeat: no warning, no takeover. 45 ms late is one miss: a warning only.
    # (N-8 correction: 10 and 40 ms, timed from the schedule, failed about 1 run in 16 on a
    # loaded machine; the delay is now timed from the previous heartbeat sent.)
    t0 = pair.now
    for _ in range(5):
        pair.delay_heartbeat(NODE_A, 5)
        pair.wait(60)
    assert pair.log.select("heartbeat_missed", after=t0) == []
    t1 = pair.now
    pair.delay_heartbeat(NODE_A, 45)
    pair.wait(200)
    # Counted from t0: a miss is stamped with when the heartbeat was due, which can be a few ms
    # before t1 (bug found in the N-8 20-run check, 1 run in 20).
    assert t1 >= t0
    assert [e.data["misses"] for e in pair.log.select("heartbeat_missed", after=t0)] == [1]
    assert pair.log.first("takeover", after=t0) is None and pair.vip_owner == NODE_A


def test_an_unhealthy_standby_does_not_take_the_site(pair):
    t0 = pair.now
    pair.fail_attestation(NODE_B)
    pair.suppress_heartbeats(NODE_A)
    pair.wait(500)
    assert pair.log.first("takeover", after=t0) is None
    refused = pair.log.first("takeover_refused", after=t0)
    assert refused is not None and refused.data["reason"] == "STANDBY_UNHEALTHY"
    assert pair.vip_owner == NODE_A


@pytest.mark.parametrize("run", range(3))
def test_failed_attestation_is_heard_at_once(run):
    # Not at the primary's next scheduled heartbeat (up to 50 ms later): it sends one now.
    try:
        t = ServicesTarget(cluster=True)
    except Unsupported as exc:
        pytest.skip(f"N+1 pair not available: {exc}")
    try:
        t0 = t.now
        t.fail_attestation(NODE_A)
        t.wait(200)
        take = t.log.first("takeover", after=t0)
        assert take is not None and take.t_ms - t0 < 10, None if take is None else take.t_ms - t0
    finally:
        t.close()


def test_attestation_failure_stands_the_primary_down_at_once(pair):
    feed(pair, range(3))
    before = same_state(pair)
    t0 = pair.now
    pair.fail_attestation(NODE_A)
    pair.wait(300)
    take = pair.log.first("takeover", after=t0)
    assert take is not None and take.data["cause"] == "ATTESTATION_FAILURE"
    # N-8: the failed primary is then fenced (powered off) before the standby takes the site.
    assert pair.role(NODE_A) == "off" and pair.fenced(NODE_A) and pair.vip_owner == NODE_B
    assert state(pair, NODE_B) == before
