"""RH-3 (#374; blueprint 4.5, TC-G-10 extended, Q2): return home.

Services target only, on RH-1's rig: the real N+1 site pair (N-7), neighbours as separate edge
processes, the sensors as this test's UDP sockets following the feed path. After a neighbour
has taken the site's sensors, the site's primary is powered on again. The neighbour reads its
beacons; once the site's edge has been healthy for the stable period, a named ATC Shift
Supervisor approves the return. The feed path moves home, the neighbour keeps the sensors bound
until the site has carried its feeds for the confirmation window, then lets go: no track break.
If the site's edge drops before or during the return, the feeds stay on the neighbour.

Q2's stable period is 60 s in service; these tests use 3 s (as CORE-5's failback tests shorten
theirs). Synthetic traffic only (G-2 R-3).
"""
from __future__ import annotations

import os
import threading
import time

from test_rh1_rehome_services import (  # noqa: F401  (fixtures)
    COUNT,
    N1,
    N2,
    P1_AUDIENCE,
    SEED,
    SITE,
    Rig,
    beacon_key,
    check_rehomed,
    rig,
    wait_for,
)
from test_rh2_capacity_services import fill
from nexus_harness import schemas
from nexus_harness.services import NODE_A, NODE_B

STABLE_MS = 3_000          # Q2: 60 s in service (nexus_rehome::RETURN_STABLE_MS)
CONFIRM_MS = 1_500         # nexus_rehome::RETURN_CONFIRM_MS is 2 s in service; longer than
                           # ingest's 1 s silence, so a silent-sensor caution would show
SUPERVISOR = ("sup.okafor", "ATC_SHIFT_SUPERVISOR")


def watch(r: Rig, node: str, config: str, confirm_ms: int = CONFIRM_MS) -> dict:
    ch = r.nb[node]["ch"] if node in r.nb else r.start(node)
    st = ch.call("rehome_watch", node=node, site=SITE, config=config, route_file=r.route,
                 key_label=r.label, return_stable_ms=STABLE_MS, return_confirm_ms=confirm_ms)
    r.nb[node]["beacon"] = st["beacon_port"]
    return st


def play(r: Rig, scans: int = 450) -> None:
    """RH-1's player, for longer: these tests run past its 12 s of traffic. The sensors send
    every 100 ms to whoever the feed path points at."""
    ch = next(n["ch"] for n in r.nb.values() if not n.get("dead"))
    blocks = []
    for k in range(scans):
        b = ch.call("scenario_blocks", seed=SEED, count=COUNT, t_s=float(k))
        blocks.append([(r.radar, bytes.fromhex(x)) for x in b["radar"]]
                      + [(r.adsb, bytes.fromhex(x)) for x in b["adsb"]])

    def run() -> None:
        for scan in blocks:
            if r._stop.is_set():
                return
            owner = r.route_owner()
            if owner:
                dest, port = owner, r.nb[owner]["feed"]
            else:
                dest = r.t._vip_file_owner()
                port = None if dest in r.t._dead else r.site_port.get(dest or "")
            if port:
                for sock, b in scan:
                    sock.sock.sendto(b, ("127.0.0.1", port))
                r.sent[dest] = r.sent.get(dest, 0) + len(scan)
            time.sleep(0.1)

    r._player = threading.Thread(target=run, daemon=True)
    r._player.start()


def rehomed(r: Rig, confirm_ms: int = CONFIRM_MS, fill_n1: int = 0) -> int:
    """Both neighbours watch, the site is lost and N1 (or, when N1 is full, N2) takes it.
    Returns the time the site was lost."""
    cfg = r.config([N1, N2])
    watch(r, N1, cfg, confirm_ms)
    watch(r, N2, cfg, confirm_ms)
    if fill_n1:
        fill(r, N1, fill_n1, seed=7)
    r.beacons()
    r.armed()
    play(r)
    time.sleep(1.0)
    t0 = r.lose_site()
    return t0


def site_back(r: Rig, host: str) -> None:
    """The site's host is powered on again: its feed listener, its sensors and its beacon."""
    ch = r.t._boot(host, "primary")
    r.site_port[host] = ch.call("feed_listen")["port"]
    ch.call("feed_bind", sac=0, sic=1, source=r.radar.source)
    ch.call("feed_bind", sac=0, sic=2, source=r.adsb.source)
    ports = [n["beacon"] for n in r.nb.values() if n["beacon"] and not n.get("dead")]
    ch.call("rehome_beacon_start", site=SITE, ports=ports, key_label=r.label)


def ask(r: Rig, node: str, by: str, role: str):
    try:
        return r.nb[node]["ch"].call("rehome_return", by=by, role=role)
    except Exception as exc:  # the channel raises the edge's refusal
        return str(exc)


def returns(r: Rig, node: str) -> list[dict]:
    return [e["payload"] for e in r.pull(node) if e["kind"] == "audit"
            and e["payload"].get("action") == "EDGE_SENSORS_RETURN"]


def datagrams(r: Rig, node: str) -> int:
    """Datagrams the neighbour has seen from the site's sensors (a running count)."""
    return int(r.nb[node]["ch"].call("feed_stats")["datagrams"])


def site_admitted(r: Rig, host: str) -> int:
    return int(r.t._node(host).call("feed_stats")["admitted"])


def test_a_supervisor_brings_the_feeds_home_after_60_s_healthy_with_no_track_break(rig):
    r = rig
    primary = r.t.primary
    t0 = rehomed(r)
    check_rehomed(r, N1, 1, t0)
    assert wait_for(lambda: r.nb[N1]["ch"].call("tracks")["count"] > 0, 3.0)

    # The site is still down: nobody may bring the feeds home.
    assert "RETURN_NOT_READY" in str(ask(r, N1, *SUPERVISOR))
    # N2 does not hold them.
    assert "RETURN_NOT_HELD" in str(ask(r, N2, *SUPERVISOR))

    site_back(r, primary)
    back_at = r.now()
    # Healthy, but not for the stable period yet.
    time.sleep(1.0)
    assert "RETURN_NOT_READY" in str(ask(r, N1, *SUPERVISOR))
    # An operator or an engineer never approves, even when ready.
    ready = wait_for(lambda: r.first(N1, "return_ready"), STABLE_MS / 1000 + 3)
    assert ready and ready["healthy_ms"] >= STABLE_MS
    assert ready["t_ms"] - back_at >= STABLE_MS - 100, ready
    assert "RETURN_ROLE" in str(ask(r, N1, "op.lee", "ATC_OPERATOR"))
    assert "RETURN_ROLE" in str(ask(r, N1, "eng.kim", "SITE_ENGINEER"))
    assert "RETURN_NO_NAME" in str(ask(r, N1, "", "ATC_SHIFT_SUPERVISOR"))
    assert r.route_owner() == N1, "a refusal never moves the feeds"

    nb_seen = datagrams(r, N1)
    ok = ask(r, N1, *SUPERVISOR)
    assert isinstance(ok, dict) and ok["approved"] and ok["by"] == "sup.okafor", ok

    # No track break: while the site's edge builds its tracks from its own feeds again, the
    # neighbour still holds live tracks for them (make before break).
    sw = wait_for(lambda: r.first(N1, "return_switched"), 2.0)
    assert sw and sw["by"] == "sup.okafor"
    overlap = wait_for(lambda: (r.t._node(primary).call("tracks")["count"] > 0
                                and r.nb[N1]["ch"].call("feed_stats")["bound"]
                                and r.nb[N1]["ch"].call("tracks")["count"] > 0), 2.0)
    assert overlap, "a moment with the site's aircraft tracked nowhere"
    first_home = wait_for(lambda: site_admitted(r, primary) > 0 and r.now(), 2.0)
    assert first_home and first_home - sw["t_ms"] <= 500, (first_home, sw)

    done = wait_for(lambda: r.first(N1, "sensors_returned"), CONFIRM_MS / 1000 + 3)
    assert done, r.pull(N1)[-6:]
    assert done["approved_by"] == "sup.okafor" and done["role"] == "ATC_SHIFT_SUPERVISOR"
    assert done["t_ms"] - sw["t_ms"] >= CONFIRM_MS
    assert sorted(done["sensors"]) == ["0/1", "0/2"]
    assert r.route_owner() is None, "the feeds are home"
    assert r.nb[N1]["ch"].call("feed_stats")["bound"] == {}
    assert nb_seen > 0, "the neighbour carried the feeds until the switch"
    assert r.sent.get(primary, 0) > 0, "the sensors feed the site again"
    assert r.t._node(primary).call("tracks")["count"] > 0

    # Logged by name: every refusal and the approval, in security.audit.v1.
    audits = returns(r, N1)
    for a in audits:
        assert schemas.errors("security.audit.v1", a) == [], a
    by = [(a["actor"]["principal_id"], a["decision"]) for a in audits]
    assert ("op.lee", "DENY") in by and ("eng.kim", "DENY") in by
    assert by.count(("sup.okafor", "ALLOW")) == 2, by       # approved, then done
    adv = [e for e in r.pull(N1) if e["kind"] == "alert" and "returned home" in e["message"]]
    assert adv and adv[0]["level"] == "ADVISORY" and "sup.okafor" in adv[0]["message"]
    assert P1_AUDIENCE <= set(adv[0]["audience"])

    # The neighbour no longer watches the site's sensors (none reported silent there), and
    # both neighbours watch the site again.
    assert wait_for(lambda: any(e["kind"] == "rehome_watching" and e.get("again")
                                for e in r.pull(N1)), 2.0)
    assert wait_for(lambda: any(e["kind"] == "rehome_watching" and e.get("again")
                                for e in r.pull(N2)), STABLE_MS / 1000 + 5)
    time.sleep(1.5)
    silent = [e for e in r.pull(N1) if e["kind"] == "sensor_silent"
              and e["sensor"] in ("0/1", "0/2") and e["t_ms"] >= sw["t_ms"]]
    assert silent == [], silent
    assert r.nb[N1]["ch"].call("rehome_status")["phase"] == "watching"


def test_the_edge_dropping_before_or_during_the_return_keeps_the_feeds_on_the_neighbour(rig):
    r = rig
    primary = r.t.primary
    t0 = rehomed(r, confirm_ms=3_000)
    check_rehomed(r, N1, 1, t0)

    # Back, ready, then it drops again before anyone approves: the 60 s start again.
    site_back(r, primary)
    assert wait_for(lambda: r.first(N1, "return_ready"), STABLE_MS / 1000 + 3)
    r.t.power_off(primary)
    assert wait_for(lambda: r.first(N1, "return_not_ready"), 2.0)
    assert "RETURN_NOT_READY" in str(ask(r, N1, *SUPERVISOR))
    assert r.route_owner() == N1

    # Back again; approved; it drops during the return (after the switch).
    site_back(r, primary)
    assert wait_for(lambda: len([e for e in r.pull(N1) if e["kind"] == "return_ready"]) == 2,
                    STABLE_MS / 1000 + 3)
    ok = ask(r, N1, *SUPERVISOR)
    assert isinstance(ok, dict) and ok["approved"], ok
    sw = wait_for(lambda: r.first(N1, "return_switched"), 2.0)
    assert sw
    time.sleep(0.3)
    r.t.power_off(primary)
    gone = r.now()
    ab = wait_for(lambda: r.first(N1, "return_aborted"), 3.0)
    assert ab, r.pull(N1)[-6:]
    assert ab["phase"] == "during_return" and ab["reason"] == "RETURN_EDGE_DROPPED"
    assert ab["feeds"] == "neighbour" and ab["by"] == "sup.okafor"
    assert ab["t_ms"] - gone <= 500, "the neighbour noticed within a few missed beacons"
    assert r.route_owner() == N1, "the feeds stay on the neighbour"
    assert r.first(N1, "sensors_returned") is None
    # Its bindings were never dropped: the feeds are live there again at once.
    assert set(r.nb[N1]["ch"].call("feed_stats")["bound"].values()) == {"0/1", "0/2"}
    before = datagrams(r, N1)
    assert wait_for(lambda: datagrams(r, N1) > before, 1.0), "feeds not back on the neighbour"
    assert r.nb[N1]["ch"].call("feed_stats")["refused"] == {}
    caution = [e for e in r.pull(N1) if e["kind"] == "alert" and "stopped" in e["message"]]
    assert caution and caution[0]["level"] == "CAUTION" and "sup.okafor" in caution[0]["message"]
    deny = [a for a in returns(r, N1) if a["decision"] == "DENY"
            and "RETURN_EDGE_DROPPED" in a["threat_indicators"]]
    assert deny and deny[0]["actor"]["principal_id"] == "sup.okafor"
    assert r.nb[N1]["ch"].call("rehome_status")["phase"] == "holding"


def test_rh2_declines_are_cleared_by_the_return(rig):
    """RH-2: rank 1 had no room and declined; rank 2 took the site. The decline belongs to that
    loss only: the return clears it, so the next loss starts with rank 1 again."""
    r = rig
    primary = r.t.primary
    t0 = rehomed(r, fill_n1=743)
    check_rehomed(r, N2, 2, t0)
    marker = f"{r.route}.declined.{N1}"
    assert os.path.exists(marker)
    site_back(r, primary)
    assert wait_for(lambda: r.first(N2, "return_ready"), STABLE_MS / 1000 + 3)
    ok = ask(r, N2, *SUPERVISOR)
    assert isinstance(ok, dict) and ok["approved"], ok
    assert wait_for(lambda: r.first(N2, "sensors_returned"), CONFIRM_MS / 1000 + 3)
    assert not os.path.exists(marker), "RH-2's decline outlived the loss"
    assert r.route_owner() is None
    assert not [p for p in os.listdir(r.dir) if ".declined." in p or p.endswith(".no-room")]
