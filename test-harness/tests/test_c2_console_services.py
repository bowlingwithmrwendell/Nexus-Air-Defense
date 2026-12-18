"""C-2 (#214): live tracks on the console, served by the real edge over mutual TLS.

Services target only. A fresh test PKI per test; the edge serves the built console (console/dist)
and its air picture at /tracks to a client holding a test operator card. Synthetic traffic only
(G-2 R-3): the edge's built-in scenario.

TC-4.1-04 and TC-4.1-06 (console side): the picture keeps arriving at ≥ 10 Hz while isolated,
the console says ISOLATED · VIEW ONLY, and nothing on it can send a command.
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


@pytest.fixture
def edge(tmp_path):
    try:
        pki = make_test_pki(tmp_path / "pki")
        t = ServicesTarget(edge_env=ServicesTarget.console_env(pki))
    except Unsupported as exc:
        if os.environ.get("NEXUS_REQUIRE_BINARIES") == "1":
            pytest.fail(f"C-2 needs the services, the test PKI tool and the built console: {exc}")
        pytest.skip(f"C-2 needs the services, the test PKI tool and the built console: {exc}")
    if "console" not in t.capabilities("nexus-edge"):
        t.close()
        pytest.skip("edge built without the console")
    try:
        yield t, pki
    finally:
        t.close()


def connect(t, pki, card: str | None = "operator") -> http.client.HTTPSConnection:
    ctx = ssl.create_default_context(cafile=str(pki.cert("ca")))
    if card:
        ctx.load_cert_chain(str(pki.cert(card)), str(pki.key(card)))
    return http.client.HTTPSConnection("localhost", t.console_port(), context=ctx, timeout=5)


def get(conn: http.client.HTTPSConnection, path: str) -> tuple[int, dict, bytes]:
    conn.request("GET", path)
    r = conn.getresponse()
    return r.status, dict(r.getheaders()), r.read()


def picture(conn) -> dict:
    # The edge's first display frame comes 50 ms after it starts; until then, 503.
    deadline = time.monotonic() + 1.0
    while True:
        status, headers, body = get(conn, "/tracks")
        if status != 503 or time.monotonic() > deadline:
            break
        time.sleep(0.05)
    assert status == 200, body
    assert headers["Cache-Control"] == "no-store"
    return json.loads(body)


def feed(t, scans, count=6):
    for k in scans:
        assert t.ingest_scenario(seed=21, count=count, t_s=float(k))["refused_blocks"] == 0


def test_no_card_no_console(edge):
    t, pki = edge
    conn = connect(t, pki, card=None)
    with pytest.raises((ssl.SSLError, ConnectionError, http.client.RemoteDisconnected)):
        get(conn, "/tracks")
    for card in ("expired", "revoked", "wrong_issuer"):
        with pytest.raises((ssl.SSLError, ConnectionError, http.client.RemoteDisconnected)):
            get(connect(t, pki, card=card), "/")


def test_tracks_arrive_at_10_hz_and_keep_coming_when_isolated(edge):
    t, pki = edge
    feed(t, range(3))
    conn = connect(t, pki)
    # The tracker takes the fed scans on its next tick and the picture is rebuilt every 50 ms,
    # so the first frame can predate them. Wait for one that includes them (well inside 1 s).
    deadline = time.monotonic() + 1.0
    while len((first := picture(conn))["tracks"]) < 6 and time.monotonic() < deadline:
        time.sleep(0.02)
    assert first["link"] == "HEALTHY"
    assert len(first["tracks"]) == 6, "one track per aircraft on the console"
    track = first["tracks"][0]
    assert track["id"].startswith("EDGE-US-SW-04-T")
    assert {"e", "n", "ve_kt", "vn_kt", "age_ms", "alt_ft", "squawk", "stale"} <= set(track)
    # C-4 (#375): what the declutter filters work on. The tracker has no classifier yet, so
    # every track is UNKNOWN, which no filter can hide (Q3). Sources are the sensors ("sac/sic").
    assert all(tr["class"] == "UNKNOWN" for tr in first["tracks"])
    assert all(tr["sources"] and set(tr["sources"]) <= {"0/1", "0/2"} for tr in first["tracks"])
    # FD-3 (#470): each track carries its IFF for the label, as evidence. Every scenario aircraft
    # is either civil (all null) or military (all four set); the class stays UNKNOWN either way.
    for tr in first["tracks"]:
        iff = tr["iff"]
        assert set(iff) == {"mode1", "mode2", "mode4", "mode5"}, iff
        assert all(v is None for v in iff.values()) or all(v is not None for v in iff.values()), iff
        assert iff["mode4"] in (None, "VALID", "INVALID", "NO_REPLY")
        assert iff["mode5"] in (None, "AUTHENTICATED", "NOT_AUTHENTICATED")

    t.cut_backhaul()
    deadline = time.monotonic() + 1.0
    while picture(conn)["link"] != "ISOLATED":
        assert time.monotonic() < deadline, "the console never heard the edge was isolated"
        time.sleep(0.02)

    # Two seconds of polling at the console's own rate, on one connection.
    seen, start = [], time.monotonic()
    while time.monotonic() - start < 2.0:
        p = picture(conn)
        assert p["link"] == "ISOLATED"
        seen.append(p["frame_ms"])
        time.sleep(0.1)
    frames = len(set(seen))
    span_s = (max(seen) - min(seen)) / 1000
    assert frames / span_s >= 10, f"{frames} new frames in {span_s:.2f} s"
    assert len(p["tracks"]) == 6, "isolation never hides a track"


def test_stale_tracks_are_marked_not_hidden(edge):
    t, pki = edge
    feed(t, range(2), count=3)
    conn = connect(t, pki)
    assert not any(tr["stale"] for tr in picture(conn)["tracks"])
    time.sleep(6.5)  # no new reports: the tracker marks the tracks stale at 6 s
    p = picture(connect(t, pki))  # the idle connection was closed after 5 s, as a browser expects
    assert len(p["tracks"]) == 3 and all(tr["stale"] for tr in p["tracks"]), p["tracks"]


def test_the_console_offers_no_control(edge):
    t, pki = edge
    conn = connect(t, pki)
    status, _, page = get(conn, "/")
    assert status == 200
    html = page.decode()
    for word in ("<form", "<button", "<input", "<select", "<textarea"):
        assert word not in html, f"the console page has a {word}"
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        c = connect(t, pki)
        c.request(method, "/tracks")
        assert c.getresponse().status == 405, method
    _, _, app = get(connect(t, pki), "/app.js")
    js = app.decode()
    assert 'fetch("/tracks"' in js
    # C-3 (#215), Product Owner 2026-11-28 (option A): one more request, the acknowledgment.
    # Before: one fetch, GET /tracks. After: two, and the second is only POST /alerts/<id>/ack.
    # C-5 (#376): two more, the session state (GET /session) and the card sign-in (one POST).
    assert 'fetch("/session"' in js and "fetch(SIGNIN_PATH, {" in js
    # C-7 (#378): two more, the failover panel (GET /failover) and its control (one POST). An
    # edge's console has no failover controls: its server answers 404 and the panel stays hidden.
    assert 'fetch("/failover"' in js and "fetch(path, {" in js
    # C-6 (#377): one more, the co-sign step (one POST to /cosign/request, /approve or /confirm,
    # whichever single step the node allows this card). Its state comes with GET /session, so
    # there is no new poll.
    assert "fetch(coSignPath, {" in js
    # All together: seven requests, four of them POSTs (acknowledgment, sign-in, failover,
    # co-sign step).
    assert js.count("fetch(") == 7, "GET /tracks, C-3's ack, C-5's state and sign-in, C-7's panel and control, C-6's step"
    assert "fetch(ackPath(id)" in js and js.count('method: "POST"') == 4
    status, _, _ = get(connect(t, pki), "/failover")
    assert status == 404, "no failover controls on an edge's console"
    c = connect(t, pki, "supervisor")
    c.request("POST", "/failover/now", headers={"X-Nexus-Ack": "1"})
    assert c.getresponse().status == 404
    assert all(m not in js for m in ('method: "PUT"', 'method: "PATCH"', 'method: "DELETE"'))
