"""RH-2 (#373; blueprint 4.5 and 3.4, TC-G-10 neighbour path): the neighbour's capacity rule.

Services target only, on RH-1's rig (the real N+1 site pair, neighbours as separate edge
processes, the sensors as this test's UDP sockets). A neighbour takes a lost site's feeds only if
its own tracks plus the site's last-known track count fit in its rated 750, all or none; its own
tracks are never dropped to make room; a neighbour that declines lets the next one go at once;
when no neighbour has room nobody claims, and CORE-6 marks the sector NO COVERAGE.

The site's count comes from its hosts' signed beacons. A neighbour's own tracks are made by the
edge's own simulated feed (`load_start`, as SC-1): simulator traffic only (G-2 R-3).
"""
from __future__ import annotations

import time

from test_rh1_rehome_services import (  # noqa: F401  (fixtures)
    N1,
    N2,
    REHOME_MS_MAX,
    Rig,
    beacon_key,
    check_rehomed,
    rig,
    wait_for,
)
from nexus_harness import schemas

RATED = 750            # services/edge link::RATED_TRACKS (blueprint 3.4, SC-1)
HOLD_OFF_MS = 500      # nexus_rehome::HOLD_OFF_MS: what rank 2 waits for a silent rank 1


def site_load(r: Rig, timeout_s: float = 10.0) -> int:
    """The site's track count as its beacons tell every watching neighbour, once it is steady
    for a second and the same at each of them and at the site's primary."""
    end = time.monotonic() + timeout_s
    last, since = None, time.monotonic()
    while time.monotonic() < end:
        seen = {n["ch"].call("rehome_status")["site_tracks"] for n in r.nb.values()
                if n["beacon"] and not n.get("dead")}
        held = r.t._node(r.t.primary).call("tracks")["count"]
        now = (seen.pop() if len(seen) == 1 else None, held)
        if now[0] is not None and now[0] == held and held > 0:
            if now != last:
                last, since = now, time.monotonic()
            elif time.monotonic() - since >= 1.0:
                return held
        time.sleep(0.05)
    raise AssertionError(f"the site's load never settled: beacons say {seen}, primary holds {held}")


def fill(r: Rig, node: str, count: int, seed: int) -> list[int]:
    """Gives `node` exactly `count` tracks of its own; returns their IDs."""
    ch = r.nb[node]["ch"]
    ch.call("load_start", count=count, hz=2.0, seed=seed)
    try:
        held = wait_for(lambda: ch.call("tracks")["count"] >= count, 30.0, step=0.1)
        assert held, f"{node} holds {ch.call('tracks')['count']} of {count} tracks"
    finally:
        ch.call("load_stop")
    ids = sorted(ch.call("tracks")["ids"])
    assert len(ids) == count, f"{node}: {len(ids)} tracks for {count} aircraft"
    return ids


def decision(r: Rig, node: str) -> dict:
    d = wait_for(lambda: r.first(node, "rehome_decision"), 3.0)
    assert d is not None, f"{node} logged no decision: {r.pull(node)[-5:]}"
    return d


def denials(r: Rig, node: str) -> list[dict]:
    return [e["payload"] for e in r.pull(node) if e["kind"] == "audit"
            and e["payload"].get("action") == "EDGE_SENSORS_REHOME"
            and e["payload"]["decision"] == "DENY"]


def kept(r: Rig, node: str, own: list[int]) -> None:
    """Every one of the neighbour's own tracks is still held (none dropped to make room)."""
    now = set(r.nb[node]["ch"].call("tracks")["ids"])
    gone = [i for i in own if i not in now]
    assert not gone, f"{node} dropped {len(gone)} of its own tracks: {gone[:10]}"


def test_a_full_neighbour_takes_none_and_the_next_takes_at_once(rig):
    r = rig
    cfg = r.config([N1, N2])
    r.watch(N1, cfg)
    r.watch(N2, cfg)
    r.beacons()
    r.armed()
    r.play()
    incoming = site_load(r)
    # Rank 1: one track short of room (own + incoming = 751 > 750).
    own = fill(r, N1, RATED - incoming + 1, seed=73)
    t0 = r.lose_site()
    d1 = decision(r, N1)
    assert (d1["decision"], d1["reason"]) == ("DECLINE", "REHOME_NO_ROOM"), d1
    assert (d1["own_tracks"], d1["incoming_tracks"], d1["limit"], d1["total"]) == \
        (len(own), incoming, RATED, RATED + 1), d1
    assert d1["sum"] == f"own {len(own)} + incoming {incoming} = {RATED + 1} > {RATED}"
    # Rank 2 has room and takes everything, within 2 s ...
    took = check_rehomed(r, N2, 2, t0)
    d2 = decision(r, N2)
    assert (d2["decision"], d2["own_tracks"], d2["incoming_tracks"]) == ("CLAIM", 0, incoming)
    moved = r.first(N2, "sensors_rehomed")
    assert (moved["own_tracks"], moved["incoming_tracks"], moved["limit"]) == (0, incoming, RATED)
    # ... at once: it did not wait out the hold-off for a neighbour that had said no.
    lost2 = r.first(N2, "site_edges_lost")
    waited = moved["t_ms"] - lost2["t_ms"]
    assert waited < HOLD_OFF_MS // 2, f"rank 2 waited {waited} ms after rank 1 declined"
    # Rank 1: nothing registered or bound, no re-home, every own track kept, audited DENY.
    assert r.nb[N1]["ch"].call("feed_stats")["bound"] == {}
    assert r.first(N1, "sensors_rehomed") is None
    kept(r, N1, own)
    deny = denials(r, N1)
    assert len(deny) == 1 and "REHOME_NO_ROOM" in deny[0]["threat_indicators"], deny
    assert schemas.errors("security.audit.v1", deny[0]) == []
    assert r.first(N1, "rehome_no_neighbour_room") is None, "rank 2 still had room"
    assert r.route_owner() == N2
    print(f"RH2_REHOME_MS rank1_full rank2_took={took} waited_after_decline={waited} "
          f"own1={len(own)} incoming={incoming}")


def test_no_neighbour_with_room_means_nobody_claims(rig):
    r = rig
    cfg = r.config([N1, N2])
    r.watch(N1, cfg)
    r.watch(N2, cfg)
    r.beacons()
    r.armed()
    r.play()
    incoming = site_load(r)
    own = {N1: fill(r, N1, RATED - incoming + 1, seed=74),
           N2: fill(r, N2, RATED - incoming + 5, seed=76)}
    r.lose_site()
    for n, extra in ((N1, 1), (N2, 5)):
        d = decision(r, n)
        assert (d["decision"], d["total"]) == ("DECLINE", RATED + extra), d
    # Rank 2 decided at once after rank 1's decline.
    lost2, d2 = r.first(N2, "site_edges_lost"), r.first(N2, "rehome_decision")
    assert d2["t_ms"] - lost2["t_ms"] < HOLD_OFF_MS // 2, (lost2, d2)
    # Exactly one of them says nobody has room, with a P1 (whichever saw both declines first).
    said = wait_for(lambda: [(n, e) for n in (N1, N2) for e in r.pull(n)
                             if e["kind"] == "rehome_no_neighbour_room"], 2.0)
    assert len(said) == 1, said
    who, none = said[0]
    assert none["neighbours"] == [N1, N2] and none["reported_by"] == who, none
    p1 = [e for e in r.pull(who) if e["kind"] == "alert" and e.get("priority") == "P1"]
    assert p1 and "NO COVERAGE" in p1[-1]["message"] and "> 750" in p1[-1]["message"], p1
    time.sleep((REHOME_MS_MAX + 500) / 1000)
    # Nobody took the feeds (no partial, silent picture): CORE-6 marks NO COVERAGE.
    assert r.route_owner() is None
    for n in (N1, N2):
        assert r.nb[n]["ch"].call("feed_stats")["bound"] == {}
        assert r.first(n, "sensors_rehomed") is None
        kept(r, n, own[n])
        assert len(denials(r, n)) == 1


def test_exactly_750_is_room_and_own_tracks_stay(rig):
    r = rig
    cfg = r.config([N1])
    r.watch(N1, cfg)
    r.beacons()
    r.armed()
    r.play()
    incoming = site_load(r)
    own = fill(r, N1, RATED - incoming, seed=75)
    t0 = r.lose_site()
    d = decision(r, N1)
    assert (d["decision"], d["reason"], d["total"]) == ("CLAIM", "REHOME_ROOM", RATED), d
    took = check_rehomed(r, N1, 1, t0)
    kept(r, N1, own)
    print(f"RH2_REHOME_MS exactly_750 took={took} own={len(own)} incoming={incoming}")
