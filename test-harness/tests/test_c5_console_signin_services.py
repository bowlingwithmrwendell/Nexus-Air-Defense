"""C-5 (#376): card sign-in and session state on the console (Principles 1-3, TC-4.1-05).

Services target only: the real edge, its sessions (A-3, A-8) and revocation list (A-6), and the
real console server over mutual TLS with the test PKI's cards. The card holder's name always
comes from the card in the handshake. Sign-in at the core is the harness's stand-in for the
core's token key, exactly as for every A-3/A-8 harness sign-in; the edge checks the token as it
checks a real core's, then drops it. Synthetic traffic and synthetic people only (G-2 R-3).

What is checked here:
- the sign-in screen's state: VIEW ONLY until the card signs in, then CONTROL; always one of two
- after islanding: VIEW ONLY at once, no sign-in while cut off (NO_CACHED_LOGIN), and once the
  link is back the operator signs in again from the console to regain control (A-8)
- a revoked card: VIEW ONLY, its sign-in refused, and the picture never stops (Principle 3)
- TC-4.1-05 (console side): no cookie, no-store on every reply, no token in any reply; a
  different card on the same console gets nothing from the first; every attempt is audited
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

OPERATOR = "Test Operator 01"      # the test PKI's operator card (common name)
SUPERVISOR = "Test Supervisor 01"
# C-6 (#377) added "cosign": null while connected, the co-sign panel while cut off.
SESSION_KEYS = {"card", "state", "reason", "can_sign_in", "expires_in_s", "cosign"}


@pytest.fixture
def edge(tmp_path):
    try:
        pki = make_test_pki(tmp_path / "pki")
        t = ServicesTarget(edge_env=ServicesTarget.console_env(pki))
    except Unsupported as exc:
        if os.environ.get("NEXUS_REQUIRE_BINARIES") == "1":
            pytest.fail(f"C-5 needs the services, the test PKI tool and the built console: {exc}")
        pytest.skip(f"C-5 needs the services, the test PKI tool and the built console: {exc}")
    if "console" not in t.capabilities("nexus-edge"):
        t.close()
        pytest.skip("edge built without the console")
    try:
        yield t, pki
    finally:
        t.close()


def connect(t, pki, card: str = "operator") -> http.client.HTTPSConnection:
    ctx = ssl.create_default_context(cafile=str(pki.cert("ca")))
    ctx.load_cert_chain(str(pki.cert(card)), str(pki.key(card)))
    return http.client.HTTPSConnection("localhost", t.console_port(), context=ctx, timeout=5)


def call(t, pki, method: str, path: str, card: str = "operator", headers=None):
    c = connect(t, pki, card)
    c.request(method, path, headers=headers or {})
    r = c.getresponse()
    body = r.read()
    c.close()
    return r.status, {k.lower(): v for k, v in r.getheaders()}, body


def nothing_to_keep(headers: dict, body: bytes) -> None:
    """TC-4.1-05, console side: nothing in a reply a browser could keep or replay."""
    assert headers["cache-control"] == "no-store"
    assert "set-cookie" not in headers
    assert b"nad1." not in body, "a token reached the browser"


def session(t, pki, card: str = "operator") -> dict:
    status, headers, body = call(t, pki, "GET", "/session", card)
    assert status == 200, body
    nothing_to_keep(headers, body)
    s = json.loads(body)
    assert set(s) == SESSION_KEYS, s
    assert s["state"] in ("CONTROL", "VIEW_ONLY"), "always one of the two"
    return s


def sign_in(t, pki, card: str = "operator", headers=None) -> tuple[int, dict]:
    h = {"X-Nexus-Ack": "1"} if headers is None else headers
    status, hdrs, body = call(t, pki, "POST", "/signin", card, h)
    nothing_to_keep(hdrs, body)
    return status, json.loads(body) if body.startswith(b"{") else {}


def wait_for(t, pki, want: dict, within_s: float = 1.0, card: str = "operator") -> dict:
    deadline = time.monotonic() + within_s
    while True:
        s = session(t, pki, card)
        if all(s[k] == v for k, v in want.items()):
            return s
        assert time.monotonic() < deadline, f"console still says {s}, wanted {want}"
        time.sleep(0.02)


def picture_ok(t, pki) -> dict:
    status, headers, body = call(t, pki, "GET", "/tracks")
    assert status == 200, body
    return json.loads(body)


def audits(t, after: int) -> list[dict]:
    t.wait(50)
    out = [e.data["payload"] for e in t.log.select("audit", after=after)
           if e.data["payload"]["action"] in ("SESSION_OPEN", "SESSION_REAUTHENTICATED")
           and e.data["payload"]["actor"]["source_ip"] == "console"]
    for a in out:
        assert schemas.errors("security.audit.v1", a) == []
    return out


# ---- the sign-in screen: VIEW ONLY until the card signs in, then CONTROL ----------------------

def test_view_only_until_the_card_signs_in_then_control(edge):
    t, pki = edge
    t0 = t.now
    s = session(t, pki)
    assert s == {"card": OPERATOR, "state": "VIEW_ONLY", "reason": "NOT_SIGNED_IN",
                 "can_sign_in": True, "expires_in_s": None, "cosign": None}
    assert t.edge_control(OPERATOR) == "DENY"
    status, r = sign_in(t, pki)
    assert status == 200 and r["decision"] == "ALLOW", r
    assert r["session"]["state"] == "CONTROL" and r["session"]["card"] == OPERATOR
    s = session(t, pki)
    assert s["state"] == "CONTROL" and s["reason"] == "SIGNED_IN"
    assert 890 <= s["expires_in_s"] <= 900, "a 15-minute sign-in"
    # The console's word and the edge's decision agree.
    assert t.edge_session_mode(OPERATOR) == "CONTROL"
    assert t.edge_control(OPERATOR) == "ALLOW"
    a = audits(t, t0)
    assert [(x["action"], x["decision"], x["actor"]["principal_id"]) for x in a] == [
        ("SESSION_OPEN", "ALLOW", OPERATOR)]


def test_the_name_is_the_cards_never_the_requests(edge):
    t, pki = edge
    status, r = sign_in(t, pki, card="supervisor",
                        headers={"X-Nexus-Ack": "1", "X-Principal": OPERATOR, "X-Operator": OPERATOR})
    assert status == 200 and r["session"]["card"] == SUPERVISOR
    assert session(t, pki, "operator")["state"] == "VIEW_ONLY", "the operator was not signed in"
    assert t.edge_session_mode(OPERATOR) is None
    # Without the console's header, or with a body: refused before the edge is asked.
    for headers in ({}, {"X-Nexus-Ack": "yes"}):
        status, _, _ = call(t, pki, "POST", "/signin", "operator", headers)
        assert status == 403
    status, _, _ = call(t, pki, "POST", "/signin", "operator",
                        {"X-Nexus-Ack": "1", "Content-Length": "0", "Transfer-Encoding": "chunked"})
    assert status == 400
    assert t.edge_session_mode(OPERATOR) is None


# ---- A-8: after islanding the operator signs in again from the console ----------------------

def test_after_islanding_the_operator_signs_in_again_from_the_console(edge):
    t, pki = edge
    t.ingest_scenario(seed=5, count=4, t_s=0.0)
    assert sign_in(t, pki)[1]["decision"] == "ALLOW"
    assert session(t, pki)["state"] == "CONTROL"

    cut_at = time.monotonic()
    t.cut_backhaul()
    s = wait_for(t, pki, {"state": "VIEW_ONLY", "reason": "EDGE_ISOLATED"}, within_s=0.5)
    print(f"C5 cut->VIEW_ONLY on the console: {(time.monotonic() - cut_at) * 1000:.0f} ms")
    assert s["can_sign_in"] is False and s["expires_in_s"] is None
    # No sign-in while cut off: a login is never taken from a cache (TC-4.1-05).
    t0 = t.now
    status, r = sign_in(t, pki)
    assert status == 403 and r["decision"] == "DENY" and r["reason"] == "NO_CACHED_LOGIN", r
    assert r["session"]["state"] == "VIEW_ONLY"
    assert [(x["decision"], x["threat_indicators"]) for x in audits(t, t0)] == [
        ("DENY", ["NO_CACHED_LOGIN"])]
    # Seeing never stops.
    p = picture_ok(t, pki)
    assert p["link"] == "ISOLATED" and len(p["tracks"]) == 4

    back_at = time.monotonic()
    t.restore_backhaul()
    s = wait_for(t, pki, {"reason": "SIGN_IN_AGAIN"}, within_s=2.0)
    print(f"C5 restore->SIGN_IN_AGAIN on the console: {(time.monotonic() - back_at) * 1000:.0f} ms")
    assert s["state"] == "VIEW_ONLY" and s["can_sign_in"] is True, "rejoining restores no control"
    assert t.edge_control(OPERATOR) == "DENY"
    t1 = t.now
    status, r = sign_in(t, pki)
    assert status == 200 and r["decision"] == "ALLOW", r
    assert session(t, pki)["state"] == "CONTROL"
    assert t.edge_control(OPERATOR) == "ALLOW"
    assert [x["action"] for x in audits(t, t1)] == ["SESSION_REAUTHENTICATED"]


# ---- a failed or revoked card: VIEW ONLY, and tracking never stops ---------------------------

def test_a_revoked_card_gets_view_only_and_the_picture_keeps_running(edge):
    t, pki = edge
    t.ingest_scenario(seed=6, count=3, t_s=0.0)
    assert sign_in(t, pki)[1]["decision"] == "ALLOW"
    assert session(t, pki)["state"] == "CONTROL"
    assert t.core_revoke(OPERATOR) is True, "the connected edge got the list"
    s = wait_for(t, pki, {"state": "VIEW_ONLY"}, within_s=1.0)
    assert s["reason"] == "NOT_SIGNED_IN", "the revoked person's session was ended"
    t0 = t.now
    status, r = sign_in(t, pki)
    assert status == 403 and r["reason"] == "CREDENTIAL_REVOKED", r
    assert r["session"]["state"] == "VIEW_ONLY"
    assert [(x["decision"], x["threat_indicators"]) for x in audits(t, t0)] == [
        ("DENY", ["CREDENTIAL_REVOKED"])]
    assert t.edge_control(OPERATOR) == "DENY"
    # The picture never depended on the sign-in.
    for _ in range(5):
        assert len(picture_ok(t, pki)["tracks"]) == 3
    # Another card is unaffected.
    assert sign_in(t, pki, card="supervisor")[1]["decision"] == "ALLOW"


# ---- TC-4.1-05 (console side): nothing about a login is cached in the browser ---------------

def test_nothing_about_a_login_is_kept_in_the_browser(edge):
    t, pki = edge
    status, headers, page = call(t, pki, "GET", "/")
    assert status == 200
    nothing_to_keep(headers, page)
    assert headers["clear-site-data"] == '"cache", "cookies", "storage"', "opening wipes the origin"
    html = page.decode()
    assert 'id="signin"' in html
    for word in ("<form", "<input", "password", "type=\"password\""):
        assert word not in html.lower(), f"the page has {word}"
    status, headers, app = call(t, pki, "GET", "/app.js")
    nothing_to_keep(headers, app)
    # (console/test/storage.test.mjs checks the same file has no browser-storage code.)
    status, r = sign_in(t, pki)
    assert r["decision"] == "ALLOW"
    # The browser was given a state and a reason, nothing it could present again.
    assert set(r) == {"decision", "reason", "session"} and set(r["session"]) == SESSION_KEYS
    # A fresh page with a different card gets nothing from the first card's sign-in.
    assert session(t, pki, "supervisor")["state"] == "VIEW_ONLY"
    # Presenting the operator's reply back, as a cookie or a header, counts for nothing: the
    # card in the handshake decides, and the server reads neither.
    replay = json.dumps(r["session"])
    for extra in ({"Cookie": "session=" + replay}, {"X-Session": replay}):
        status, headers, body = call(t, pki, "GET", "/session", "supervisor", extra)
        assert json.loads(body)["state"] == "VIEW_ONLY" and json.loads(body)["card"] == SUPERVISOR
    assert t.edge_session_mode(SUPERVISOR) is None
