"""RH-1 (#372; blueprint 4.5, TC-G-10 neighbour path): re-home to the neighbour within 2 s.

Services target only. The site is the real N+1 pair (N-7); each neighbour is the normal edge
binary in its own process. The site's hosts beacon their neighbours (signed, key store); when
both hosts are lost, the first reachable neighbour in the site's signed, ranked list claims the
site's secondary feed path and takes its sensors. The sensors are this test's UDP sockets: they
send to whoever the feed path points at (the site's virtual IP owner, or the neighbour that
claimed the feeds), as N-7's simulated network does.

Synthetic traffic only (G-2 R-3): the seeded scenario's blocks, over real sockets. The beacon key
is made in the throwaway test key store under a name unique to each test, and destroyed after.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import tempfile
import threading
import time
import uuid

import pytest

from nexus_harness import schemas
from nexus_harness.services import EDGE_NODE_ID, NODE_A, NODE_B, ServicesTarget
from nexus_harness.target import Unsupported

SITE = EDGE_NODE_ID
N1, N2, ROGUE = "EDGE-US-SW-07", "EDGE-US-SW-09", "EDGE-US-SW-66"
SITE_POS = (32.9, -97.04)          # the harness site's radar (nexus-edge `SITE`)
SEED, COUNT = 41, 8
REHOME_MS_MAX = 2_000               # blueprint 4.5
P1_AUDIENCE = {"Security Operations", "ATC Shift Supervisors"}


class Sensor:
    """One of the site's sensors: a UDP socket of its own (its source is signed in the config)."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))

    @property
    def source(self) -> str:
        host, port = self.sock.getsockname()
        return f"{host}:{port}"

    def close(self) -> None:
        self.sock.close()


def sign(key, text: str) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    sig = key.sign(text.encode(), ec.ECDSA(hashes.SHA256()))
    return json.dumps({"config": text, "signature": sig.hex()}).encode()


class Rig:
    """The site pair, its sensors, its feed path, and up to two neighbours."""

    def __init__(self, t: ServicesTarget, label: str) -> None:
        self.t = t
        self.label = label
        self.dir = tempfile.mkdtemp(prefix="nad-rh1-")
        self.route = os.path.join(self.dir, "route")
        self.radar, self.adsb = Sensor(), Sensor()
        self.nb: dict[str, dict] = {}       # node -> channel, feed port, beacon port
        self.events: dict[str, list[dict]] = {}
        self.site_port: dict[str, int] = {}
        self._player: threading.Thread | None = None
        self._stop = threading.Event()
        self.sent: dict[str, int] = {}
        t.neighbours_up = True
        for host in (NODE_A, NODE_B):
            ch = t._node(host)
            self.site_port[host] = ch.call("feed_listen")["port"]
            ch.call("feed_bind", sac=0, sic=1, source=self.radar.source)
            ch.call("feed_bind", sac=0, sic=2, source=self.adsb.source)

    # ---- the site's signed configuration ----------------------------------------------
    def text(self, neighbours: list[str], site: str = SITE) -> str:
        sensor = lambda sic, kind, s: {"sac": 0, "sic": sic, "kind": kind, "name": f"{kind}-a",
                                       "lat": SITE_POS[0], "lon": SITE_POS[1], "source": s.source}
        return json.dumps({
            "site_id": site, "hosts": [NODE_A, NODE_B], "neighbours": neighbours,
            "sensors": [sensor(1, "radar", self.radar), sensor(2, "adsb", self.adsb)],
            "set_by": "ops.harness", "issued_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            # RH-5 (#421): this rig has no core, so the signed configuration says beacons only
            # (the default, when absent, is that the core must agree).
            "witness": "none"})

    def write(self, body: bytes) -> str:
        path = os.path.join(self.dir, f"site-{uuid.uuid4().hex[:8]}.json")
        with open(path, "wb") as f:
            f.write(body)
        return path

    def config(self, neighbours: list[str]) -> str:
        return self.write(sign(self.t.mode_key, self.text(neighbours)))

    # ---- neighbours ---------------------------------------------------------------------
    def start(self, node: str):
        name = f"nexus-edge-{node.lower()}"
        self.t._start(name, binary="nexus-edge")
        ch = self.t.services[name]
        self.nb[node] = {"ch": ch, "feed": ch.call("feed_listen")["port"], "beacon": None}
        return ch

    def watch(self, node: str, config: str) -> dict:
        ch = self.nb[node]["ch"] if node in self.nb else self.start(node)
        st = ch.call("rehome_watch", node=node, site=SITE, config=config, route_file=self.route,
                     key_label=self.label)
        self.nb[node]["beacon"] = st["beacon_port"]
        return st

    def kill(self, node: str) -> None:
        """The neighbour is down (unreachable)."""
        ch = self.nb[node]["ch"]
        ch.proc.kill()
        ch.proc.wait()
        self.nb[node]["dead"] = True

    def beacons(self) -> None:
        ports = [n["beacon"] for n in self.nb.values() if n["beacon"] and not n.get("dead")]
        for host in (NODE_A, NODE_B):
            self.t._node(host).call("rehome_beacon_start", site=SITE, ports=ports,
                                    key_label=self.label)

    def armed(self, timeout_s: float = 3.0) -> None:
        """Waits until every watching neighbour has heard both hosts."""
        end = time.monotonic() + timeout_s
        for node, n in self.nb.items():
            while n["beacon"] and not n.get("dead"):
                if n["ch"].call("rehome_status")["beacons"] >= 10:
                    break
                assert time.monotonic() < end, f"{node} hears no beacons"
                time.sleep(0.02)

    def now(self) -> int:
        ch = next(n["ch"] for n in self.nb.values() if not n.get("dead"))
        return int(ch.call("now")["now_ms"])

    def pull(self, node: str) -> list[dict]:
        evs = self.events.setdefault(node, [])
        n = self.nb[node]
        if not n.get("dead"):
            evs.extend(n["ch"].call("events")["events"])
        return evs

    def first(self, node: str, kind: str):
        return next((e for e in self.pull(node) if e["kind"] == kind), None)

    def route_owner(self) -> str | None:
        try:
            with open(self.route) as f:
                return f.read().strip() or None
        except FileNotFoundError:
            return None

    # ---- the sensors, on whatever path the network gives them ---------------------------
    def play(self) -> None:
        ch = next(n["ch"] for n in self.nb.values() if not n.get("dead"))
        scans = []
        for k in range(120):
            b = ch.call("scenario_blocks", seed=SEED, count=COUNT, t_s=float(k))
            scans.append([(self.radar, bytes.fromhex(x)) for x in b["radar"]]
                         + [(self.adsb, bytes.fromhex(x)) for x in b["adsb"]])

        def run() -> None:
            for blocks in scans:
                if self._stop.is_set():
                    return
                owner = self.route_owner()
                if owner:                       # the secondary feed path, to the neighbour
                    dest = owner
                    port = self.nb[owner]["feed"]
                else:                           # the primary path, to the site's virtual IP
                    dest = self.t._vip_file_owner()
                    port = self.site_port.get(dest or "")
                    if dest in self.t._dead:
                        port = None             # the address points at a dead host: lost
                if port:
                    for s, b in blocks:
                        s.sock.sendto(b, ("127.0.0.1", port))
                    self.sent[dest] = self.sent.get(dest, 0) + len(blocks)
                time.sleep(0.1)

        self._player = threading.Thread(target=run, daemon=True)
        self._player.start()

    def lose_site(self) -> int:
        """Both hosts lost: the standby first, then the primary. Returns the time of the second."""
        self.t.power_off(self.t.standby)
        alive = any(not n.get("dead") for n in self.nb.values())
        t0 = self.now() if alive else 0
        self.t.power_off(self.t.primary)
        return t0

    def admitted(self, node: str) -> int:
        return int(self.nb[node]["ch"].call("feed_stats")["admitted"])

    def close(self) -> None:
        self._stop.set()
        if self._player:
            self._player.join(timeout=5)
        self.radar.close()
        self.adsb.close()
        shutil.rmtree(self.dir, ignore_errors=True)


def _key(label: str, action: str) -> None:
    t = ServicesTarget(keystore=True)
    try:
        if "rehome" not in t.capabilities("nexus-edge"):
            raise Unsupported("edge built without RH-1")
        t.services["nexus-edge"].call("rehome_key", key_label=label, action=action)
    finally:
        t.close()


@pytest.fixture(scope="module")
def beacon_key():
    """The site's beacon key (in the field, from the key ceremony). Made once, before any host
    opens the shared test token, under a name unique to this run; destroyed after."""
    label = f"nad-rh1-{uuid.uuid4().hex[:12]}-nbr-hmac"
    try:
        _key(label, "generate")
    except Unsupported as exc:
        pytest.skip(f"key store or RH-1 not available: {exc}")
    yield label
    _key(label, "destroy")


@pytest.fixture
def rig(beacon_key):
    try:
        t = ServicesTarget(cluster=True)
    except Unsupported as exc:
        pytest.skip(f"N+1 pair not available: {exc}")
    r = Rig(t, beacon_key)
    yield r
    r.close()
    t.close()


def wait_for(cond, timeout_s: float, step: float = 0.01):
    end = time.monotonic() + timeout_s
    while time.monotonic() < end:
        v = cond()
        if v:
            return v
        time.sleep(step)
    return cond()


def check_rehomed(r: Rig, node: str, rank: int, t0: int) -> int:
    """The site's sensors are live at `node` within 2 s; logged and a P1 raised. Returns ms."""
    moved = wait_for(lambda: r.first(node, "sensors_rehomed"), 3.0)
    assert moved is not None, f"{node} did not take the site's sensors: {r.pull(node)[-5:]}"
    took = moved["t_ms"] - t0
    assert moved["site"] == SITE and moved["neighbor"] == node and moved["rank"] == rank
    assert moved["path"] == "secondary" and sorted(moved["sensors"]) == ["0/1", "0/2"]
    assert took <= REHOME_MS_MAX, f"re-homed {took} ms after the site was lost"
    # Live: datagrams from the site's sensors become tracks at the neighbour, within 2 s.
    live = wait_for(lambda: r.admitted(node) > 0 and r.now(), 3.0)
    assert live and live - t0 <= REHOME_MS_MAX, f"no live feed at {node} within 2 s"
    stats = r.nb[node]["ch"].call("feed_stats")
    assert stats["refused"] == {}, stats
    assert wait_for(lambda: r.nb[node]["ch"].call("tracks")["count"] > 0, 2.0)
    evs = r.pull(node)
    p1 = [e for e in evs if e["kind"] == "alert" and e.get("priority") == "P1"]
    assert p1 and P1_AUDIENCE <= set(p1[0]["audience"]), p1
    audits = [e["payload"] for e in evs if e["kind"] == "audit"
              and e["payload"].get("action") == "EDGE_SENSORS_REHOME"]
    assert audits and audits[0]["decision"] == "ALLOW", audits
    assert "SITE_EDGES_LOST" in audits[0]["threat_indicators"]
    assert schemas.errors("security.audit.v1", audits[0]) == []
    assert r.route_owner() == node
    return took


def test_rank_one_takes_the_sensors_within_2_s_and_rank_two_stands_back(rig):
    r = rig
    cfg = r.config([N1, N2])
    assert r.watch(N1, cfg)["rank"] == 1
    assert r.watch(N2, cfg)["rank"] == 2
    r.beacons()
    r.armed()
    r.play()
    time.sleep(0.5)
    before = r.sent.get(r.t.vip_owner, 0)
    assert before > 0, "the site's sensors feed the site first"
    t0 = r.lose_site()
    took = check_rehomed(r, N1, 1, t0)
    lost = r.first(N1, "site_edges_lost")
    assert lost and {h["host"] for h in lost["hosts"]} == {NODE_A, NODE_B}
    back = wait_for(lambda: r.first(N2, "rehome_stood_back"), 2.0)
    assert back and back["owner"] == N1
    assert r.first(N2, "sensors_rehomed") is None
    assert r.nb[N2]["ch"].call("feed_stats")["bound"] == {}, "rank 2 binds nothing"
    print(f"RH1_REHOME_MS rank=1 {took}")


def test_rank_two_takes_the_sensors_when_rank_one_is_unreachable(rig):
    r = rig
    cfg = r.config([N1, N2])
    r.watch(N1, cfg)
    r.watch(N2, cfg)
    r.beacons()
    r.armed()
    r.kill(N1)
    r.play()
    time.sleep(0.3)
    t0 = r.lose_site()
    took = check_rehomed(r, N2, 2, t0)
    print(f"RH1_REHOME_MS rank=2 {took}")


def test_no_neighbour_reachable_means_no_re_home(rig):
    r = rig
    cfg = r.config([N1, N2])
    r.watch(N1, cfg)
    r.watch(N2, cfg)
    r.beacons()
    r.armed()
    r.play()
    r.kill(N1)
    r.kill(N2)
    r.lose_site()
    time.sleep((REHOME_MS_MAX + 500) / 1000)
    # Nothing took the feeds: CORE-6 (#367) marks the sector NO COVERAGE.
    assert r.route_owner() is None


def test_losing_one_host_is_n7s_failover_not_a_re_home(rig):
    r = rig
    cfg = r.config([N1])
    r.watch(N1, cfg)
    r.beacons()
    r.armed()
    r.t.power_off(r.t.standby)
    time.sleep(1.0)
    assert r.first(N1, "site_edges_lost") is None
    assert r.route_owner() is None


def test_a_neighbour_not_in_the_signed_list_is_never_used(rig):
    r = rig
    good = r.config([N1])
    # Not listed: refused and audited at the start; it never watches, so never takes.
    r.start(ROGUE)
    with pytest.raises(Exception, match="REHOME_NEIGHBOUR_NOT_LISTED"):
        r.watch(ROGUE, good)
    # Altered after signing to list it: the signature no longer verifies.
    with open(good, "rb") as f:
        v = json.loads(f.read())
    v["config"] = v["config"].replace(N1, ROGUE)
    altered = r.write(json.dumps(v).encode())
    with pytest.raises(Exception, match="REHOME_CONFIG_BAD_SIGNATURE"):
        r.watch(ROGUE, altered)
    # Unsigned, or signed by another key: refused the same way.
    unsigned = r.write(json.dumps({"config": r.text([ROGUE])}).encode())
    with pytest.raises(Exception, match="REHOME_CONFIG_BAD_SIGNATURE"):
        r.watch(ROGUE, unsigned)
    from nexus_harness.services import mode_key
    foreign = r.write(sign(mode_key(), r.text([ROGUE])))
    with pytest.raises(Exception, match="REHOME_CONFIG_BAD_SIGNATURE"):
        r.watch(ROGUE, foreign)
    denials = [e["payload"] for e in r.pull(ROGUE) if e["kind"] == "audit"
               and e["payload"].get("action") == "EDGE_SENSORS_REHOME"]
    assert len(denials) == 4 and all(d["decision"] == "DENY" for d in denials)
    assert all(schemas.errors("security.audit.v1", d) == [] for d in denials)
    # The listed neighbour takes the site; the rogue has nothing bound and saw nothing.
    r.watch(N1, good)
    r.beacons()
    r.armed()
    r.play()
    time.sleep(0.3)
    t0 = r.lose_site()
    check_rehomed(r, N1, 1, t0)
    assert r.nb[ROGUE]["ch"].call("feed_stats")["bound"] == {}
    assert r.first(ROGUE, "sensors_rehomed") is None
