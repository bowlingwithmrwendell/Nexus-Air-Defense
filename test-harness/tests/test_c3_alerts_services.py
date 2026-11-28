"""C-3 (#215): tiered alerts, grouped and counted, acknowledged with one action (FR-4.2).

Services target only: the real edge, its alert service and, for the console checks, the real
console server over mutual TLS with test cards. Synthetic alerts only (G-2 R-3): raised through
the edge's own alert path (`alert_raise` adds them as edge events, like every edge alert), plus
one real N-3 Caution from a spoofed ADS-B report.

TC-G-15 (alert storm): several hundred alerts at once, one of them a P1. The P1 stays on top and
every alert is counted. The operator sign-off part of the case stays with the tester.
TC-G-14 (alerting failure): the alert service is stopped and a P1 raised. The console's frame,
built by the display thread (a separate path), says alerting has FAILED; the P1 is kept and
arrives on top when the service is back.

Acknowledgment (Product Owner 2026-11-28, option A): one action, any card holder with an edge
session, VIEW ONLY included. Every acknowledgment, allowed or refused, is audited with the name.
"""
from __future__ import annotations

import http.client
import json
import os
import ssl
import time

import pytest

from nexus_harness import schemas
from nexus_harness.pki import make_test_pki
from nexus_harness.services import ServicesTarget
from nexus_harness.target import Unsupported

OPERATOR = "Test Operator 01"   # the test PKI's operator card (common name)


def need(t: ServicesTarget) -> None:
    if "alerts" not in t.capabilities("nexus-edge"):
        t.close()
        pytest.skip("edge built without C-3 alerts")


@pytest.fixture
def edge():
    try:
        t = ServicesTarget()
    except Unsupported as exc:
        pytest.skip(f"services not built for the harness: {exc}")
    need(t)
    yield t
    t.close()


@pytest.fixture
def console(tmp_path):
    try:
        pki = make_test_pki(tmp_path / "pki")
        t = ServicesTarget(edge_env=ServicesTarget.console_env(pki))
    except Unsupported as exc:
        if os.environ.get("NEXUS_REQUIRE_BINARIES") == "1":
            pytest.fail(f"C-3 needs the services, the test PKI tool and the built console: {exc}")
        pytest.skip(f"C-3 needs the services, the test PKI tool and the built console: {exc}")
    need(t)
    try:
        yield t, pki
    finally:
        t.close()


def edge_call(t, op, **args):
    return t.services["nexus-edge"].call(op, **args)


def panel(t, settle_ms: int = 400) -> dict:
    t.wait(settle_ms)                                  # one tick forwards; the service takes every 100 ms
    return edge_call(t, "alerts")


def mine(p: dict, text: str) -> list[dict]:
    return [line for line in p["panel"]["lines"] if text in line["message"]]


def audits(t, after=0) -> list[dict]:
    out = [e.data["payload"] for e in t.log.select("audit", after=after)
           if e.data["payload"]["action"] == "ALERT_ACK"]
    for a in out:
        assert schemas.errors("security.audit.v1", a) == []
    return out


# ---- TC-G-15: storms are grouped and counted, the P1 on top ---------------------------------

def test_a_storm_is_grouped_and_counted_with_the_p1_on_top(edge):
    edge_call(edge, "alert_raise", count=600, level="CAUTION",
              message="storm: sensor 0/{n} report rejected")
    edge_call(edge, "alert_raise", count=1, level="WARNING", priority="P1",
              message="storm: EDGE-US-SW-04 site has no healthy host")
    edge_call(edge, "alert_raise", count=40, level="ADVISORY",
              message="storm: aerodrome data expires in {n} days")
    p = panel(edge)
    assert p["alerting"] == "OK"
    lines = [line for line in p["panel"]["lines"] if line["message"].startswith("storm:")]
    assert [(line["tier"], line["count"]) for line in lines] == [
        ("WARNING", 1), ("CAUTION", 600), ("ADVISORY", 40)], "P1 first, then by tier"
    assert lines[0]["priority"] == "P1"
    assert sum(line["count"] for line in lines) == 641, "every alert counted, none dropped"
    assert p["panel"]["total"] >= 641


def test_each_tier_is_kept_apart_and_unknown_levels_are_warnings(edge):
    for level in ("ADVISORY", "CAUTION", "WARNING", "CRITICAL", "LOUD"):
        edge_call(edge, "alert_raise", level=level, message=f"tiers: {level.lower()} alert")
    tiers = {line["message"].split()[1]: line["tier"] for line in mine(panel(edge), "tiers:")}
    assert tiers == {"advisory": "ADVISORY", "caution": "CAUTION", "warning": "WARNING",
                     "critical": "WARNING", "loud": "WARNING"}


def test_a_real_edge_alert_reaches_the_panel(edge):
    # N-3: a spoofed ADS-B report raises a Caution on the edge's own path.
    for k in range(3):
        assert edge.ingest_scenario(seed=5, count=6, t_s=float(k))["refused_blocks"] == 0
    edge.ingest_spoof(seed=5, count=6, index=2, t_s=3.0, d_east=3.0)
    lines = mine(panel(edge), "not used")
    assert len(lines) == 1 and lines[0]["tier"] == "CAUTION", lines


def test_no_alert_is_lost_when_events_are_collected_at_once(edge):
    # Found by a planted bug: the edge hands its events over on request, so every alert must
    # reach the alert service before that, not only at the monitor's next tick.
    for i in range(50):
        edge_call(edge, "alert_raise", level="CAUTION", message="collect: report {n} rejected")
        edge_call(edge, "events")                     # straight away, before any tick
    assert sum(line["count"] for line in mine(panel(edge), "collect:")) == 50


# ---- acknowledgment: one action, named, audited; VIEW ONLY allowed (option A) -----------------

def test_one_action_acknowledges_with_the_name_and_is_audited(edge):
    edge_call(edge, "alert_raise", level="WARNING", message="ack: EDGE-US-SW-04 failover")
    line = mine(panel(edge), "ack:")[0]
    t0 = edge.now
    # No edge session: refused, and the refusal is audited too.
    assert edge_call(edge, "alert_ack", id=line["id"], principal="sup.okafor") == {
        "decision": "DENY", "reason": "NO_EDGE_SESSION"}
    assert edge_call(edge, "edge_login", principal="sup.okafor")["decision"] == "ALLOW"
    r = edge_call(edge, "alert_ack", id=line["id"], principal="sup.okafor")
    assert r["decision"] == "ALLOW" and r["by"] == "sup.okafor" and r["count"] == 1
    after = mine(panel(edge), "ack:")[0]
    assert after["acknowledged"] and after["acked_by"] == "sup.okafor"
    assert after["id"] == line["id"], "still listed: acknowledging is not removing"
    edge.wait(50)
    a = audits(edge, t0)
    assert [(x["decision"], x["actor"]["principal_id"]) for x in a] == [
        ("DENY", "sup.okafor"), ("ALLOW", "sup.okafor")]
    assert a[0]["threat_indicators"] == ["NO_EDGE_SESSION"]
    assert a[1]["resource"].endswith(f"/alerts/{line['id']}")
    # A wrong id is refused and audited.
    assert edge_call(edge, "alert_ack", id=999_999, principal="sup.okafor")["reason"] == "NO_SUCH_ALERT"


def test_acknowledging_works_in_view_only(edge):
    edge_call(edge, "edge_login", principal="sup.okafor")
    edge_call(edge, "alert_raise", level="WARNING", message="viewonly: link lost")
    line = mine(panel(edge), "viewonly:")[0]
    t0 = edge.now
    edge.cut_backhaul()
    edge.wait(400)
    assert edge.first_status("ISOLATED", after=t0) is not None
    assert edge_call(edge, "edge_session_mode", principal="sup.okafor")["mode"] == "READ_ONLY"
    assert edge_call(edge, "alert_ack", id=line["id"], principal="sup.okafor")["decision"] == "ALLOW"
    # Seen is not control: the same session still has no control.
    assert edge_call(edge, "edge_control", principal="sup.okafor")["decision"] == "DENY"


def test_a_new_alert_reopens_an_acknowledged_line(edge):
    edge_call(edge, "edge_login", principal="sup.okafor")
    edge_call(edge, "alert_raise", level="CAUTION", message="reopen: buffer write failed")
    line = mine(panel(edge), "reopen:")[0]
    edge_call(edge, "alert_ack", id=line["id"], principal="sup.okafor")
    edge_call(edge, "alert_raise", level="CAUTION", message="reopen: buffer write failed")
    again = mine(panel(edge), "reopen:")[0]
    assert not again["acknowledged"] and again["new_since_ack"] == 1 and again["count"] == 2


# ---- TC-G-14: alerting failure is reported on a separate path ---------------------------------

def test_a_stopped_alert_service_is_reported_and_its_alerts_kept(edge):
    edge_call(edge, "alert_service", running=False)
    edge_call(edge, "alert_raise", level="WARNING", priority="P1",
              message="down: raised while alerting was down")
    deadline = time.monotonic() + 3.0
    while edge_call(edge, "alerts")["alerting"] != "FAILED":
        assert time.monotonic() < deadline, "alerting failure never reported"
        edge.wait(100)
    assert mine(edge_call(edge, "alerts"), "down:") == [], "not taken while down"
    edge_call(edge, "alert_service", running=True)
    p = panel(edge)
    assert p["alerting"] == "OK"
    assert p["panel"]["lines"][0]["message"].startswith("down:"), "kept, and on top"


# ---- the console: the frame carries alerts; the one POST is the acknowledgment -------------------

def connect(t, pki, card="operator"):
    ctx = ssl.create_default_context(cafile=str(pki.cert("ca")))
    ctx.load_cert_chain(str(pki.cert(card)), str(pki.key(card)))
    return http.client.HTTPSConnection("localhost", t.console_port(), context=ctx, timeout=5)


def frame(t, pki) -> dict:
    deadline = time.monotonic() + 2.0
    while True:
        c = connect(t, pki)
        c.request("GET", "/tracks")
        r = c.getresponse()
        body = r.read()
        c.close()
        if r.status == 200:
            return json.loads(body)
        assert time.monotonic() < deadline, r.status
        time.sleep(0.05)


def post_ack(t, pki, alert_id, header=True, card="operator", extra=None):
    c = connect(t, pki, card)
    headers = {"X-Nexus-Ack": "1"} if header else {}
    c.request("POST", f"/alerts/{alert_id}/ack", headers={**headers, **(extra or {})})
    r = c.getresponse()
    out = r.status, r.read()
    c.close()
    return out


def test_the_console_frame_says_when_alerting_has_failed(console):
    t, pki = console
    f = frame(t, pki)
    assert f["alerting"] == "OK" and "lines" in f["alerts"]
    edge_call(t, "alert_service", running=False)
    t0 = time.monotonic()
    while frame(t, pki)["alerting"] != "FAILED":
        assert time.monotonic() - t0 < 3.0, "the console was never told"
        time.sleep(0.1)
    edge_call(t, "alert_service", running=True)
    t.wait(300)
    assert frame(t, pki)["alerting"] == "OK"


def test_one_click_on_the_console_acknowledges_as_the_card_holder(console):
    t, pki = console
    edge_call(t, "alert_raise", level="WARNING", message="console: EDGE-US-SW-04 failover")
    line = mine(panel(t), "console:")[0]
    # The card holder has no edge session yet: refused, audited, nothing recorded.
    status, body = post_ack(t, pki, line["id"])
    assert status == 403 and json.loads(body)["reason"] == "NO_EDGE_SESSION"
    edge_call(t, "edge_login", principal=OPERATOR)
    assert post_ack(t, pki, line["id"], header=False)[0] == 403, "console header required"
    status, body = post_ack(t, pki, line["id"], extra={"X-Operator": "someone.else"})
    assert status == 200 and json.loads(body)["by"] == OPERATOR, "the card's name, not a header"
    # Frames are built every 50 ms: the acknowledgment is on screen within a few frames.
    t0 = time.monotonic()
    while True:
        shown = [x for x in frame(t, pki)["alerts"]["lines"] if x["id"] == line["id"]][0]
        if shown["acknowledged"]:
            break
        assert time.monotonic() - t0 < 0.2, "the acknowledgment did not reach the console in 200 ms"
        time.sleep(0.02)
    assert shown["acked_by"] == OPERATOR
    t.wait(50)
    assert [a["decision"] for a in audits(t)] == ["DENY", "ALLOW"]
    assert all(a["actor"]["principal_id"] == OPERATOR for a in audits(t)), "the card's name"
