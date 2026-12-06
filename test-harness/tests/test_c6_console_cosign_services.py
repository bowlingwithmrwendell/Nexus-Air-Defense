"""C-6 (#377): the isolated co-sign from the console (Design Principle 4; A-5a/A-5b tests).

Services target only: the real edge, its sessions and co-sign desk (A-3, A-5a, A-5b), and the
real console server over mutual TLS with the test PKI's cards. Each step is one card in the
console's reader and one POST, and the card is the one the handshake verified. The harness plays
two outside parties and nothing else, as in A-5c: the core (it sends the edge its CA root and
revocation list) and the console's card reader (a stand-in holding this run's throwaway cards,
which signs only with the card whose certificate the handshake presented). Synthetic people only.

What is checked here:
- operator's card asks, an on-site supervisor's card co-signs, the operator's card confirms:
  CONTROL (co-signed) with a 15-minute countdown; never the same person twice
- renewal before expiry is a new co-sign (CONTROL_RENEWED), and the countdown restarts
- expiry returns the console to VIEW ONLY at once (a 1-minute grant, harness only), shown as
  EXPIRED, audited with both names; control is refused
- every step, allowed or refused, is in the tamper-proof security log by name; no reply carries
  a token, a challenge or a cookie, and the picture keeps running throughout

The 60-second lapse of an unfinished request, a non-supervisor second card and a revoked second
card are proven at code level (crates/edge-access/tests/console_cosign.rs): the console server
refuses a revoked card at the handshake, and the test PKI has one supervisor and one operator.
"""
from __future__ import annotations

import http.client
import json
import math
import os
import re
import ssl
import time

import pytest

from nexus_harness import schemas
from nexus_harness.pki import make_test_pki
from nexus_harness.services import ServicesTarget
from nexus_harness.target import Unsupported

cryptography = pytest.importorskip("cryptography")
from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402

OP = "Test Operator 01"
SUP = "Test Supervisor 01"
DER = serialization.Encoding.DER
STEPS = ("COSIGN_REQUEST", "COSIGN_APPROVE", "COSIGN_CONFIRM", "CONTROL_GRANT",
         "CONTROL_GRANT_EXPIRED")


@pytest.fixture
def edge(tmp_path):
    try:
        pki = make_test_pki(tmp_path / "pki")
        t = ServicesTarget(edge_env=ServicesTarget.console_env(pki))
    except Unsupported as exc:
        if os.environ.get("NEXUS_REQUIRE_BINARIES") == "1":
            pytest.fail(f"C-6 needs the services, the test PKI tool and the built console: {exc}")
        pytest.skip(f"C-6 needs the services, the test PKI tool and the built console: {exc}")
    caps = t.capabilities("nexus-edge")
    if "console" not in caps or "console_cosign" not in caps:
        t.close()
        pytest.skip("edge built without the console co-sign")
    try:
        yield t, pki
    finally:
        t.close()


def call(t, pki, method: str, path: str, card: str = "operator", headers=None):
    ctx = ssl.create_default_context(cafile=str(pki.cert("ca")))
    ctx.load_cert_chain(str(pki.cert(card)), str(pki.key(card)))
    c = http.client.HTTPSConnection("localhost", t.console_port(), context=ctx, timeout=5)
    c.request(method, path, headers=headers or {})
    r = c.getresponse()
    body = r.read()
    c.close()
    return r.status, {k.lower(): v for k, v in r.getheaders()}, body


def nothing_to_keep(headers: dict, body: bytes) -> None:
    """Nothing in a reply a browser could keep or replay: no cookie, no token, no challenge."""
    assert headers["cache-control"] == "no-store"
    assert "set-cookie" not in headers
    assert b"nad1." not in body, "a token reached the browser"
    assert not re.search(rb"[0-9a-f]{64}", body), "a challenge or signature reached the browser"


def session(t, pki, card: str = "operator") -> dict:
    status, headers, body = call(t, pki, "GET", "/session", card)
    assert status == 200, body
    nothing_to_keep(headers, body)
    s = json.loads(body)
    assert s["state"] in ("CONTROL", "VIEW_ONLY")
    return s


def step(t, pki, name: str, card: str) -> tuple[int, dict]:
    status, headers, body = call(t, pki, "POST", f"/cosign/{name}", card, {"X-Nexus-Ack": "1"})
    nothing_to_keep(headers, body)
    r = json.loads(body)
    assert set(r) == {"decision", "reason", "session"}, r
    return status, r


def wait_for(t, pki, want: dict, within_s: float, card: str = "operator") -> dict:
    deadline = time.monotonic() + within_s
    while True:
        s = session(t, pki, card)
        if all(s[k] == v for k, v in want.items()):
            return s
        assert time.monotonic() < deadline, f"console still says {s}, wanted {want}"
        time.sleep(0.02)


def audits(t, after: int) -> list[dict]:
    t.wait(50)
    out = [e.data["payload"] for e in t.log.select("audit", after=after)
           if e.data["payload"]["action"] in STEPS]
    for a in out:
        assert schemas.errors("security.audit.v1", a) == []
    return out


def isolated_with_operator(t, pki) -> None:
    """The core sends its trust; the operator signs in at the console; then the link is cut."""
    ca = x509.load_pem_x509_certificate(pki.cert("ca").read_bytes()).public_bytes(DER)
    crl = x509.load_pem_x509_crl(pki.crl.read_bytes()).public_bytes(DER)
    t.core_trust_update(ca, crl)
    status, _, body = call(t, pki, "POST", "/signin", "operator", {"X-Nexus-Ack": "1"})
    assert status == 200, body
    t.ingest_scenario(seed=7, count=3, t_s=0.0)
    t.cut_backhaul()
    wait_for(t, pki, {"state": "VIEW_ONLY", "reason": "EDGE_ISOLATED"}, within_s=1.0)


def co_sign(t, pki) -> dict:
    """The three card steps; returns the confirm reply."""
    assert step(t, pki, "request", "operator")[1]["reason"] == "WAITING_FOR_SUPERVISOR"
    assert step(t, pki, "approve", "supervisor")[1]["reason"] == "WAITING_FOR_OPERATOR"
    status, r = step(t, pki, "confirm", "operator")
    assert status == 200, r
    return r


def test_operator_card_and_on_site_supervisor_card_co_sign_from_the_console(edge):
    t, pki = edge
    t0 = t.now
    isolated_with_operator(t, pki)
    # Cut off: VIEW ONLY. The operator (signed in before the cut) may ask; nobody else may.
    s = session(t, pki)
    assert s["cosign"]["step"] == "NONE" and s["cosign"]["may"] == "REQUEST", s
    assert session(t, pki, "supervisor")["cosign"]["may"] == "NONE"
    assert t.edge_control(OP) == "DENY"

    status, r = step(t, pki, "request", "operator")
    assert status == 200 and r["decision"] == "ALLOW", r
    assert r["session"]["cosign"]["step"] == "WAITING_FOR_SUPERVISOR"
    sup = session(t, pki, "supervisor")["cosign"]
    assert sup["may"] == "APPROVE" and sup["operator"] == OP, sup
    assert 55 <= sup["step_expires_in_s"] <= 60
    # Never the same person twice: the operator's own card cannot co-sign.
    status, r = step(t, pki, "approve", "operator")
    assert status == 403 and r["reason"] == "SAME_PERSON", r
    # The supervisor's card, read on this same console: on site.
    status, r = step(t, pki, "approve", "supervisor")
    assert status == 200 and r["reason"] == "WAITING_FOR_OPERATOR", r
    assert session(t, pki)["state"] == "VIEW_ONLY", "no control before the operator confirms"
    # Only the asking operator's own card confirms.
    status, r = step(t, pki, "confirm", "supervisor")
    assert status == 403 and r["reason"] == "NOT_THE_REQUESTING_OPERATOR", r
    status, r = step(t, pki, "confirm", "operator")
    assert status == 200 and r["reason"] == "CONTROL_GRANTED", r

    s = session(t, pki)
    assert s["state"] == "CONTROL" and s["reason"] == "COSIGN_GRANT", s
    assert 890 <= s["expires_in_s"] <= 900, "the 15-minute countdown"
    assert s["cosign"]["last"] == "GRANTED" and s["cosign"]["last_supervisor"] == SUP
    assert t.edge_control(OP) == "ALLOW", "the console's word and the edge's decision agree"
    assert session(t, pki, "supervisor")["state"] == "VIEW_ONLY", "the grant is the operator's"
    assert len(json.loads(call(t, pki, "GET", "/tracks")[2])["tracks"]) == 3, "seeing never stops"

    # Every step, by name, in order, in the tamper-proof log.
    got = [(a["action"], a["decision"], a["actor"]["principal_id"], a["threat_indicators"][-1:])
           for a in audits(t, t0)]
    assert got == [
        ("COSIGN_REQUEST", "ALLOW", OP, []),
        ("COSIGN_APPROVE", "DENY", OP, ["SAME_PERSON"]),
        ("COSIGN_APPROVE", "ALLOW", SUP, []),
        ("COSIGN_CONFIRM", "DENY", SUP, ["NOT_THE_REQUESTING_OPERATOR"]),
        ("CONTROL_GRANT", "ALLOW", OP, []),
    ], got
    grant = audits(t, t0)[-1]
    assert grant["automated_response_taken"] == f"CONTROL_GRANTED 15 min; co-signed by {SUP}"
    log = t.security_log()
    assert log["verified"] and log["write_failures"] == 0, log


def test_renewal_before_expiry_is_a_new_co_sign(edge):
    t, pki = edge
    isolated_with_operator(t, pki)
    co_sign(t, pki)
    t.wait(1500)
    before = session(t, pki)["expires_in_s"]
    t1 = t.now
    # The request alone extends nothing.
    step(t, pki, "request", "operator")
    assert session(t, pki)["expires_in_s"] <= before
    status, r = step(t, pki, "approve", "supervisor")
    assert status == 200, r
    status, r = step(t, pki, "confirm", "operator")
    assert r["reason"] == "CONTROL_RENEWED", r
    s = session(t, pki)
    assert s["state"] == "CONTROL" and s["expires_in_s"] > before, (before, s)
    assert s["cosign"]["last"] == "RENEWED"
    renewal = [a for a in audits(t, t1) if a["action"] == "CONTROL_GRANT"]
    assert [a["automated_response_taken"] for a in renewal] == [
        f"CONTROL_RENEWED 15 min; co-signed by {SUP}"]


def test_expiry_returns_the_console_to_view_only_at_once(edge):
    t, pki = edge
    t.console_cosign_minutes(1)   # harness only: the console's grant is 15 minutes otherwise
    isolated_with_operator(t, pki)
    t0 = t.now
    co_sign(t, pki)
    # When the grant ends (whole Unix seconds): read it where the second cannot have turned.
    while True:
        before = time.time()
        s = session(t, pki)
        after = time.time()
        if math.floor(before) == math.floor(after):
            break
    assert s["state"] == "CONTROL" and 55 <= s["expires_in_s"] <= 60, s
    ends = math.floor(before) + s["expires_in_s"]
    time.sleep(max(0.0, ends - 0.3 - time.time()))
    assert session(t, pki)["state"] == "CONTROL", "still in control just before the end"
    s = wait_for(t, pki, {"state": "VIEW_ONLY"}, within_s=2.0)
    late_ms = (time.time() - ends) * 1000
    print(f"C6 grant end->VIEW_ONLY on the console: {late_ms:.0f} ms")
    assert late_ms < 250, late_ms
    assert s["reason"] in ("GRANT_EXPIRED", "EDGE_ISOLATED") and s["expires_in_s"] is None, s
    assert s["cosign"]["last"] == "EXPIRED" and s["cosign"]["may"] == "REQUEST", s
    assert t.edge_control(OP) == "DENY"
    expired = [a for a in audits(t, t0) if a["action"] == "CONTROL_GRANT_EXPIRED"]
    assert len(expired) == 1, expired
    assert expired[0]["actor"]["principal_id"] == OP
    assert expired[0]["automated_response_taken"] == f"SESSION_READ_ONLY; co-signed by {SUP}"
    # Seeing never stops (the minute-old scenario tracks have aged out; the picture has not).
    status, _, body = call(t, pki, "GET", "/tracks")
    assert status == 200 and json.loads(body)["link"] == "ISOLATED"


def test_no_session_no_request_and_nothing_to_keep(edge):
    t, pki = edge
    isolated_with_operator(t, pki)
    t0 = t.now
    # The supervisor has no session from before the cut: they cannot ask, only co-sign.
    status, r = step(t, pki, "request", "supervisor")
    assert status == 403 and r["reason"] == "NO_SESSION", r
    assert r["session"]["card"] == SUP and r["session"]["state"] == "VIEW_ONLY"
    # Nothing to approve or confirm without a request.
    assert step(t, pki, "approve", "supervisor")[1]["reason"] == "NO_COSIGN_REQUEST"
    assert step(t, pki, "confirm", "operator")[1]["reason"] == "NO_COSIGN_REQUEST"
    # A name in the request counts for nothing; no header or a body is refused before the edge.
    status, _, body = call(t, pki, "POST", "/cosign/request", "supervisor",
                           {"X-Nexus-Ack": "1", "X-Principal": OP})
    assert json.loads(body)["reason"] == "NO_SESSION"
    for headers, code in (({}, 403), ({"X-Nexus-Ack": "yes"}, 403),
                          ({"X-Nexus-Ack": "1", "Content-Length": "2"}, 400)):
        status, _, _ = call(t, pki, "POST", "/cosign/request", "operator", headers)
        assert status == code, headers
    got = [(a["action"], a["actor"]["principal_id"], a["threat_indicators"][-1])
           for a in audits(t, t0)]
    assert got == [
        ("COSIGN_REQUEST", SUP, "NO_SESSION"),
        ("COSIGN_APPROVE", SUP, "NO_COSIGN_REQUEST"),
        ("COSIGN_CONFIRM", OP, "NO_COSIGN_REQUEST"),
        ("COSIGN_REQUEST", SUP, "NO_SESSION"),
    ], got
    assert session(t, pki)["cosign"]["step"] == "NONE", "refused steps left nothing open"
    # Rejoined: nothing to co-sign; the console says so with "cosign": null.
    t.restore_backhaul()
    s = wait_for(t, pki, {"reason": "SIGN_IN_AGAIN"}, within_s=2.0)
    assert s["cosign"] is None
