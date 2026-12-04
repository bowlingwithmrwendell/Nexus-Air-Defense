"""C-7 (#378): failover controls on the console (FR-4.2; blueprint 4.3).

Services target only: two real `nexus-core` processes over the three-server state store
(CORE-3), each serving the built console over mutual TLS with test cards (C-1). Synthetic data
only (G-2 R-3): test-CA cards, no real people or nodes.

- "Fail over now" (CORE-4) and "Approve failback" (CORE-5) are single actions: one POST, the
  console's header, no body, no confirmation step (the C-3 acknowledgment pattern).
- Only a shift supervisor's card is shown the controls. A forged request from any other card
  reaches the core, is refused (NOT_SUPERVISOR) and is audited under that card holder's name.
- Failback is available only while the restored primary reports itself resynced; a refusal
  comes back with its reason. Every request, allowed or refused, is audited by name.

The operator experience itself (TC-4.3-06) is a manual case; its run sheet comes from the
catalog: python -m nexus_harness.runsheets --mode manual.
"""
from __future__ import annotations

import http.client
import json
import os
import ssl
import time

import pytest

from nexus_harness.pki import make_test_pki
from nexus_harness.services import ServicesTarget
from nexus_harness.target import Unsupported

OPERATOR = "Test Operator 01"       # the test PKI's operator card (common name)
SUPERVISOR = "Test Supervisor 01"   # the test PKI's supervisor card (OU supervisor)


@pytest.fixture
def cores(tmp_path):
    try:
        pki = make_test_pki(tmp_path / "pki")
        t = ServicesTarget(core_env=ServicesTarget.console_env(pki), core_pair=True)
    except Unsupported as exc:
        if os.environ.get("NEXUS_REQUIRE_BINARIES") == "1":
            pytest.fail(f"C-7 needs the services, the test PKI tool and the built console: {exc}")
        pytest.skip(f"C-7 needs the services, the test PKI tool and the built console: {exc}")
    try:
        if "failover_console" not in t.capabilities("nexus-core"):
            pytest.skip("core built without C-7 failover controls")
        yield t, pki
    finally:
        t.close()


def call(t, pki, core, method, path, card, header=True):
    ctx = ssl.create_default_context(cafile=str(pki.cert("ca")))
    ctx.load_cert_chain(str(pki.cert(card)), str(pki.key(card)))
    c = http.client.HTTPSConnection("localhost", t.core_console_port(core), context=ctx, timeout=5)
    c.request(method, path, headers={"X-Nexus-Ack": "1"} if header else {})
    r = c.getresponse()
    status, body = r.status, r.read()
    c.close()
    return status, body


def state(t, pki, core, card) -> dict:
    status, body = call(t, pki, core, "GET", "/failover", card)
    assert status == 200, (status, body)
    return json.loads(body)


def act(t, pki, core, control, card, header=True):
    status, body = call(t, pki, core, "POST", f"/failover/{control}", card, header)
    try:
        return status, json.loads(body)
    except ValueError:
        return status, body.decode()


def audits(t, who: str) -> list[tuple[str, str]]:
    return [(a["decision"], a["automated_response_taken"]) for a in t.audit_log()
            if a["actor"]["principal_id"] == who]


def core_events(t) -> str:
    """The cores' failover events so far (for a failure message), audits left out."""
    t.audit_log()
    return "\n".join(f"{e.t_ms} {e.source} {e.kind} {e.data}" for e in t.log
                     if e.source.startswith("CORE") and e.kind not in ("audit", "core_write")
                     and not e.kind.startswith("write_"))


def wait_active(t, core: str, within_s: float = 15.0) -> float:
    t0 = time.monotonic()
    while t.active_core != core or t._core_role(core) != "ACTIVE":
        assert time.monotonic() - t0 < within_s, f"{core} never active\n{core_events(t)}"
        time.sleep(0.02)
    return (time.monotonic() - t0) * 1000.0


def test_an_operator_sees_the_state_but_no_control_and_a_forged_request_is_refused_and_audited(cores):
    t, pki = cores
    active = t.active_core
    s = state(t, pki, active, "operator")
    assert s["role"] == "ACTIVE" and s["core"] == active
    assert s["may_act"] is False, "no control for an operator"
    # Forged: an operator's card sending the supervisor's requests by hand.
    for control, response in (("now", "FAIL_OVER_REFUSED NOT_SUPERVISOR"),
                              ("failback", "FAILBACK_REFUSED NOT_SUPERVISOR")):
        status, body = act(t, pki, active, control, "operator")
        assert status == 403 and body["reason"] == "NOT_SUPERVISOR", (status, body)
        assert ("DENY", response) in audits(t, OPERATOR), "refusal audited by name"
    # Without the console's header it never reaches the core (C-3's rule), so nothing is audited.
    before = len(audits(t, SUPERVISOR))
    status, _ = act(t, pki, active, "now", "supervisor", header=False)
    assert status == 403
    assert len(audits(t, SUPERVISOR)) == before
    t.wait(1000, step=50)
    assert t.active_core == active, "nothing moved"


def test_a_supervisor_fails_over_and_approves_failback_from_the_console(cores):
    t, pki = cores
    primary = t.active_core
    other = next(c for c in t.CORES if c != primary)
    s = state(t, pki, primary, "supervisor")
    assert s["may_act"] and s["fail_over_now"], s
    assert s["failback"] is False and s["failback_blocked"] == "ALREADY_ON_PRIMARY", s

    status, body = act(t, pki, primary, "failback", "supervisor")
    assert status == 403 and body["reason"] == "ALREADY_ON_PRIMARY", (status, body)

    # One click: "Fail over now".
    status, body = act(t, pki, primary, "now", "supervisor")
    assert status == 200 and body == {"decision": "ALLOW", "action": "FAIL_OVER_NOW",
                                      "core": primary, "by": SUPERVISOR}, (status, body)
    took_over_ms = wait_active(t, other)
    mine = audits(t, SUPERVISOR)       # pulled now: the primary's site goes dark next
    assert ("ALLOW", "OPERATOR_FAIL_OVER_NOW") in mine

    # The control is only on the active core.
    status, body = act(t, pki, primary, "now", "supervisor")
    assert status == 403 and body["reason"] == "NOT_ACTIVE", (status, body)
    audits(t, SUPERVISOR)              # pulls that refusal before the primary's site goes dark

    # The primary's site is lost: failback is shown as not available, and refused with why.
    t.core_outage(primary)
    s = state(t, pki, other, "supervisor")
    assert s["role"] == "ACTIVE" and s["primary"] is False
    assert s["failback_ready"] is False and s["failback"] is False
    assert s["failback_blocked"] == "PRIMARY_NOT_RESYNCED", s
    status, body = act(t, pki, other, "failback", "supervisor")
    assert status == 403 and body["reason"] == "PRIMARY_NOT_RESYNCED", (status, body)
    # #449: "Fail over now" on the secondary would go to the primary: a failback, so it is
    # not offered either, and refused (here the primary is down: NO_OTHER_CORE).
    assert s["fail_over_now"] is False, s
    status, body = act(t, pki, other, "now", "supervisor")
    assert status == 403 and body["reason"] in ("NO_OTHER_CORE", "PRIMARY_NOT_RESYNCED"), (status, body)
    t.wait(6000, step=50)              # as TC-4.3-08: the site stays dark past the 5 s rule
    assert t._core_role(other) == "ACTIVE", core_events(t)

    # It comes back and resyncs; the panel shows failback ready only then.
    t.core_restore(primary)
    deadline = time.monotonic() + 20.0
    while not (s := state(t, pki, other, "supervisor"))["failback_ready"]:
        assert time.monotonic() < deadline, f"failback never shown ready: {s}\n{core_events(t)}"
        time.sleep(0.05)
    assert s["failback"] is True and s["failback_blocked"] is None, s
    assert s["fail_over_now"] is True, "offered once the primary is failback ready (#449)"
    assert state(t, pki, other, "operator")["may_act"] is False, "still no control for an operator"

    # One click: "Approve failback".
    status, body = act(t, pki, other, "failback", "supervisor")
    assert status == 200 and body["decision"] == "ALLOW" and body["by"] == SUPERVISOR, (status, body)
    back_ms = wait_active(t, primary)
    mine = audits(t, SUPERVISOR)
    for want in (("DENY", "FAILBACK_REFUSED ALREADY_ON_PRIMARY"),
                 ("ALLOW", "OPERATOR_FAIL_OVER_NOW"),
                 ("DENY", "FAIL_OVER_REFUSED NOT_ACTIVE"),
                 ("DENY", "FAILBACK_REFUSED PRIMARY_NOT_RESYNCED"),
                 ("ALLOW", "CONTROLLED_FAILBACK")):
        assert want in mine, f"{want} not audited under {SUPERVISOR}: {mine}"
    print(f"C7_FAIL_OVER_NOW_TO_ACTIVE_MS {took_over_ms:.0f} C7_FAILBACK_TO_ACTIVE_MS {back_ms:.0f}")
