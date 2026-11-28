"""N-8 (#210): fencing and controlled return of a failed edge host (services target only).

TC-4.2-06 to TC-4.2-08 run in test_4_2_n_plus_1.py against these same processes. These tests
cover the rest of the story:
- the fence comes before the takeover;
- no fence means no takeover;
- a fenced host that restarts stays out;
- re-admission is a person's step, needs a passing attestation, and the host returns as a
  warm standby with the same tracks;
- an unhealthy standby is reported rather than hidden;
- every fence and return is audited.

The BMC is simulated in the harness: power off kills the host's process, and only the harness
(the person at the BMC console) clears a fence. Synthetic traffic only (G-2 R-3).
"""
from __future__ import annotations

import pytest

from nexus_harness import schemas
from nexus_harness.services import NODE_A, NODE_B, ServiceError, ServicesTarget
from nexus_harness.target import Unsupported

SEED, COUNT = 13, 20


@pytest.fixture
def pair():
    try:
        t = ServicesTarget(cluster=True)
    except Unsupported as exc:
        pytest.skip(f"N+1 pair not available: {exc}")
    yield t
    t.close()


def feed(t, scans):
    for k in scans:
        r = t.ingest_at(t.vip_owner, SEED, COUNT, float(k))
        assert r.get("refused_blocks", 0) == 0 and "refused" not in r, r


def state(t, node):
    return {tr["id"]: tr for tr in t.track_state_of(node)}


def in_step(t, a, b, timeout_ms=2000):
    for _ in range(timeout_ms // 10):
        if t.cluster_status(b)["rep_applied"] >= t.cluster_status(a)["rep_written"] > 0:
            return
        t.wait(10)
    raise AssertionError("standby not in step")


def audits(t, action, after=0):
    out = [e.data["payload"] for e in t.log.select("audit", after=after)
           if e.data["payload"]["action"] == action]
    for a in out:
        assert schemas.errors("security.audit.v1", a) == []
    return out


def test_the_failed_primary_is_fenced_before_the_standby_takes_over(pair):
    t0 = pair.now
    pair.suppress_heartbeats(NODE_A)               # alive, but silent: the split-brain case
    pair.wait(600)
    fenced = pair.log.first("fenced", after=t0)
    take = pair.log.first("takeover", after=t0)
    assert fenced is not None and take is not None
    assert fenced.t_ms <= take.t_ms and fenced.data["node"] == NODE_A
    assert pair.log.select(after=t0).index(fenced) < pair.log.select(after=t0).index(take)
    assert [r["node"] for r in pair.bmc_requests()] == [NODE_A]
    assert pair.role(NODE_A) == "off" and pair.fenced(NODE_A)
    assert audits(pair, "EDGE_FENCE", t0)[0]["decision"] == "QUARANTINE"


@pytest.mark.parametrize("fault", ["silent", "refuses"])
def test_no_fence_no_takeover(pair, fault):
    # The BMC does not answer, or says it could not power the host off: taking over could leave
    # two primaries, so the standby does not, and says so as a P1.
    pair.bmc_fault(fault)
    t0 = pair.now
    pair.suppress_heartbeats(NODE_A)
    pair.wait(600)
    assert pair.log.first("takeover", after=t0) is None
    refused = pair.log.first("takeover_refused", after=t0)
    assert refused is not None and refused.data["reason"] == "FENCE_FAILED"
    p1 = pair.log.first("alert", after=t0, where=lambda e: e.data.get("priority") == "P1")
    assert p1 is not None and "could not be fenced" in p1.data["message"]
    assert pair.vip_owner == NODE_A
    assert audits(pair, "EDGE_FAILOVER", t0)[0]["threat_indicators"] == ["FENCE_FAILED"]


def test_a_fenced_host_that_restarts_stays_out(pair):
    t0 = pair.now
    pair.suppress_heartbeats(NODE_A)
    pair.wait(600)
    assert pair.restart_services(NODE_A) is False
    assert pair.role(NODE_A) == "fenced" and pair.vip_owner == NODE_B
    rejected = pair.log.first("vip_claim_rejected", after=t0)
    assert rejected is not None and rejected.source == NODE_A and rejected.data["reason"] == "FENCED"
    assert audits(pair, "EDGE_VIP_CLAIM", t0)[0]["decision"] == "DENY"
    # It takes no sensor input and sends no heartbeats either.
    assert pair.ingest_at(NODE_A, SEED, COUNT, 0.0)["refused"] == "NOT_VIP_OWNER"
    sent = pair.cluster_status(NODE_A)["heartbeats_sent"]
    pair.wait(200)
    assert pair.cluster_status(NODE_A)["heartbeats_sent"] == sent == 0


def test_return_needs_a_person_and_a_passing_attestation(pair):
    feed(pair, range(3))
    t0 = pair.now
    pair.fail_attestation(NODE_A)
    pair.wait(300)
    assert pair.vip_owner == NODE_B and pair.role(NODE_A) == "off"
    # The fault is still there: refused, audited, still fenced.
    assert pair.readmit(NODE_A) is False
    refused = pair.log.first("readmit_refused", after=t0)
    assert refused is not None and refused.data["reason"] == "ATTESTATION_INVALID"
    assert pair.fenced(NODE_A) and pair.role(NODE_A) == "candidate"
    assert audits(pair, "EDGE_READMIT", t0)[0]["decision"] == "DENY"
    # Fault cleared. Even so, a candidate cannot skip the person's step at the BMC.
    pair.restore_attestation(NODE_A)
    with pytest.raises(ServiceError, match="still fenced"):
        pair.services["nexus-edge"].call("join_as_standby", peer=NODE_B, rep_port=1, by="nobody")
    assert pair.role(NODE_A) == "candidate"
    # Re-admitted by a person: back as standby, never primary.
    feed(pair, range(3, 5))                       # tracking carried on at B meanwhile
    assert pair.readmit(NODE_A, by="eng.alvarez") is True
    assert pair.role(NODE_A) == "standby" and pair.vip_owner == NODE_B and not pair.fenced(NODE_A)
    allowed = [a for a in audits(pair, "EDGE_READMIT", t0) if a["decision"] == "ALLOW"]
    assert len(allowed) == 2 and all("eng.alvarez" in a["automated_response_taken"] for a in allowed)


def test_a_returned_host_is_a_warm_standby_with_the_same_tracks(pair):
    feed(pair, range(3))
    pair.suppress_heartbeats(NODE_A)
    pair.wait(600)
    feed(pair, range(3, 6))                       # B, primary now, carries on
    assert pair.readmit(NODE_A) is True
    in_step(pair, NODE_B, NODE_A)
    assert state(pair, NODE_A) == state(pair, NODE_B), "the snapshot gave it B's tracks exactly"
    feed(pair, range(6, 8))
    in_step(pair, NODE_B, NODE_A)
    before = state(pair, NODE_B)
    assert state(pair, NODE_A) == before
    # Now B fails: A, the returned host, takes over with the same track IDs.
    t0 = pair.now
    pair.suppress_heartbeats(NODE_B)
    pair.wait(600)
    take = pair.log.first("takeover", after=t0)
    assert take is not None and take.source == NODE_A and pair.vip_owner == NODE_A
    assert pair.fenced(NODE_B)
    assert state(pair, NODE_A) == before
    feed(pair, [8])
    assert set(state(pair, NODE_A)) == set(before)


def test_an_unhealthy_standby_is_reported_not_hidden(pair):
    t0 = pair.now
    pair.degrade(NODE_B)
    pair.suppress_heartbeats(NODE_A)
    pair.wait(600)
    assert pair.log.first("takeover", after=t0) is None
    refused = pair.log.first("takeover_refused", after=t0)
    assert refused is not None and refused.data["reason"] == "STANDBY_UNHEALTHY"
    p1 = pair.log.first("alert", after=t0, where=lambda e: e.data.get("priority") == "P1")
    assert p1 is not None and "no healthy host" in p1.data["message"]
    assert "ATC Shift Supervisors" in p1.data["audience"]
    # The core hears it: a health report marked DEGRADED goes out at once.
    assert pair.log.first("health_reported", after=t0, where=lambda e: e.data["status"] == "DEGRADED")
    assert pair.bmc_requests() == [], "nothing fenced when no one can take over"
    assert pair.vip_owner == NODE_A
