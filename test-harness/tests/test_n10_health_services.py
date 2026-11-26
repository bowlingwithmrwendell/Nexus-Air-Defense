"""N-10 (#212): edge health messages from the real edge to the real core.

Services target only. The edge measures its own machine (Linux /proc, /sys/class/thermal), so
the figures are real; the link figures come from its test link. The interval is shortened to
200 ms here (field: 10 s). Messages are checked against the JSON Schema file itself.
"""
from __future__ import annotations

import time

import pytest

from nexus_harness import schemas
from nexus_harness.services import ServicesTarget
from nexus_harness.target import Unsupported

INTERVAL_MS = 200


@pytest.fixture
def svc():
    try:
        t = ServicesTarget(edge_env={"NEXUS_HEALTH_INTERVAL_MS": str(INTERVAL_MS)})
    except Unsupported as exc:
        pytest.skip(f"services not built for the harness: {exc}")
    if "health_report" not in t.capabilities("nexus-edge"):
        t.close()
        pytest.skip("edge built without health reporting")
    yield t
    t.close()


def collect(t, seconds: float) -> list[dict]:
    out, end = [], time.monotonic() + seconds
    while time.monotonic() < end:
        out += t.health_sent()
        time.sleep(0.05)
    return out + t.health_sent()


def test_health_at_a_fixed_interval_schema_valid_and_accepted_by_the_core(svc):
    msgs = collect(svc, 1.5)
    assert 6 <= len(msgs) <= 9, f"{len(msgs)} messages in 1.5 s at {INTERVAL_MS} ms"
    for m in msgs:
        assert schemas.errors("system.health.v2", m) == [], m
        assert m["node_id"] == "EDGE-US-SW-04" and m["status"] == "HEALTHY"
        assert m["predicted_failure_probability_1h"] is None, "the edge never predicts"
        mt = m["metrics"]
        assert 0 <= mt["cpu_utilization_pct"] <= 100 and 0 < mt["memory_utilization_pct"] <= 100
        assert mt["thermal_c"] is None or -60 <= mt["thermal_c"] <= 150
        assert mt["backhaul_latency_ms"] is not None
    times = [m["timestamp_utc"] for m in msgs]
    assert times == sorted(times) and len(set(times)) == len(times)
    for i, m in enumerate(msgs):
        r = svc.core_receive_health(m, know="EDGE-US-SW-04" if i == 0 else None)
        assert r == {"accepted": True}, r


def test_isolated_health_is_kept_and_sent_on_rejoin(svc):
    collect(svc, 0.3)
    svc.cut_backhaul()
    time.sleep(0.3)
    svc.health_sent()  # anything sent just before the cut
    time.sleep(1.2)
    assert svc.health_sent() == [], "nothing leaves while isolated"
    waiting = svc.health_outbox()["waiting"]
    assert waiting >= 4, f"only {waiting} recorded while isolated"
    svc.restore_backhaul()
    msgs = collect(svc, 1.0)
    # Recorded during the cut: no latency to measure, all packets lost, status ISOLATED.
    # (Just after the link comes back the status stays ISOLATED for its 200 ms of good link,
    # while latency is measurable again; those messages are not "during the cut".)
    during = [m for m in msgs if m["metrics"]["backhaul_latency_ms"] is None]
    assert len(during) >= waiting - 1, (len(during), waiting)
    for m in during:
        assert m["status"] == "ISOLATED" and m["metrics"]["packet_loss_pct"] == 100
    times = [m["timestamp_utc"] for m in msgs]
    assert times == sorted(times), "oldest first"
    assert svc.health_outbox()["waiting"] <= 1


def test_an_invalid_message_is_refused_at_the_core_and_logged(svc):
    good = collect(svc, 0.5)[-1]
    assert svc.core_receive_health(good, know="EDGE-US-SW-04")["accepted"]
    bad = dict(good, metrics=dict(good["metrics"], cpu_utilization_pct=250))
    r = svc.core_receive_health(bad)
    assert r["accepted"] is False and r["refusal"] == "HEALTH_MESSAGE_INVALID"
    assert schemas.errors("security.audit.v1", r["audit"]) == []
    assert "field=cpu_utilization_pct" in r["audit"]["automated_response_taken"]
    assert schemas.errors("system.health.v2", bad), "the schema file refuses it too"
    assert svc.core_receive_health(good)["refusal"] == "HEALTH_NOT_NEWER"
    assert svc.core_receive_health("{nope")["refusal"] == "HEALTH_MESSAGE_INVALID"
