"""LF-1 (#297): live radar and ADS-B feeds over the site network (FR-1.1).

Services target only: the real edge listens on a UDP socket; the test plays the sensors from
its own sockets, each bound to its sensor at the edge. Synthetic traffic only (G-2 R-3): the
blocks are the seeded scenario's, sent over real sockets.

Product Owner, 2026-11-29: the 50 ms edge budget stands, from datagram arrival to tracks updated.
"""
from __future__ import annotations

import socket
import time

import pytest

from nexus_harness.services import ServiceError, ServicesTarget
from nexus_harness.target import Unsupported

SEED, COUNT = 31, 12
RADAR, ADSB = (0, 1), (0, 2)


@pytest.fixture
def edge():
    try:
        t = ServicesTarget()
    except Unsupported as exc:
        pytest.skip(f"services not built for the harness: {exc}")
    if "live_feed" not in t.capabilities("nexus-edge"):
        t.close()
        pytest.skip("edge built without LF-1")
    t._fed = True
    yield t
    t.close()


def call(t, op, **args):
    return t.services["nexus-edge"].call(op, **args)


class Sensor:
    """One sensor on the site network: a UDP socket of its own."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))

    @property
    def source(self) -> str:
        host, port = self.sock.getsockname()
        return f"{host}:{port}"

    def send(self, port: int, payload: bytes) -> None:
        self.sock.sendto(payload, ("127.0.0.1", port))

    def close(self) -> None:
        self.sock.close()


@pytest.fixture
def site(edge):
    port = call(edge, "feed_listen")["port"]
    radar, adsb = Sensor(), Sensor()
    call(edge, "feed_bind", sac=RADAR[0], sic=RADAR[1], source=radar.source)
    call(edge, "feed_bind", sac=ADSB[0], sic=ADSB[1], source=adsb.source)
    yield edge, port, radar, adsb
    radar.close()
    adsb.close()
    call(edge, "feed_stop")


def blocks(t, t_s: float) -> tuple[list[bytes], list[bytes]]:
    b = call(t, "scenario_blocks", seed=SEED, count=COUNT, t_s=t_s)
    return [bytes.fromhex(x) for x in b["radar"]], [bytes.fromhex(x) for x in b["adsb"]]


def settle(t, datagrams: int, timeout_s: float = 3.0) -> dict:
    """Waits until the edge has handled `datagrams` datagrams in total."""
    deadline = time.monotonic() + timeout_s
    while True:
        st = call(t, "feed_stats")
        if st["datagrams"] >= datagrams:
            return st
        assert time.monotonic() < deadline, f"only {st['datagrams']} of {datagrams} arrived"
        time.sleep(0.02)


def play(t, port, radar, adsb, scans, sent=0) -> int:
    for k in scans:
        r, a = blocks(t, float(k))
        for b in r:
            radar.send(port, b)
        for b in a:
            adsb.send(port, b)
        sent += len(r) + len(a)
        time.sleep(0.02)
    return sent


def test_live_radar_and_adsb_over_udp_become_tracks_within_50_ms(site):
    t, port, radar, adsb = site
    sent = play(t, port, radar, adsb, range(10))
    st = settle(t, sent)
    assert st["refused"] == {}, st
    assert st["admitted"] == sent
    assert t.tracks == COUNT, "radar and ADS-B of each aircraft make one track"
    lat = st["arrival_to_track_us"]
    assert lat["max"] < 50_000, f"slowest datagram {lat['max']} µs, budget 50 ms"


def test_a_source_no_sensor_is_bound_to_is_refused_and_counted(site):
    t, port, radar, adsb = site
    sent = play(t, port, radar, adsb, range(3))
    settle(t, sent)
    before = t.track_info()["updates"]
    stranger = Sensor()
    try:
        r, _ = blocks(t, 3.0)
        for b in r:
            stranger.send(port, b)
        st = settle(t, sent + len(r))
        assert st["refused"]["UNKNOWN_SOURCE"] == len(r)
        assert st["unknown_sources"][stranger.source] == len(r)
        assert t.track_info()["updates"] == before, "nothing from it reached a track"
    finally:
        stranger.close()


def test_a_bound_source_sending_another_sensors_identity_is_refused(site):
    t, port, radar, adsb = site
    sent = play(t, port, radar, adsb, range(3))
    settle(t, sent)
    before = t.track_info()["updates"]
    counts_before = call(t, "ingest_counts", sac=RADAR[0], sic=RADAR[1])["sensor"]
    r, _ = blocks(t, 3.0)
    for b in r:                                     # radar blocks from the ADS-B station's socket
        adsb.send(port, b)
    st = settle(t, sent + len(r))
    assert st["refused"]["SOURCE_MISMATCH"] == len(r)
    assert t.track_info()["updates"] == before
    assert call(t, "ingest_counts", sac=RADAR[0], sic=RADAR[1])["sensor"] == counts_before, \
        "the radar's counts did not move: the spoofed blocks were refused before ingest"


def test_malformed_datagrams_are_refused_never_guessed(site):
    t, port, radar, adsb = site
    sent = play(t, port, radar, adsb, range(3))
    settle(t, sent)
    before = t.track_info()["updates"]
    r, _ = blocks(t, 3.0)
    good = r[0]
    bad = [b"\x30\x00", good[:-3], good[:3] + b"\xff" * 20, b"\x99" + good[1:]]
    for b in bad:
        radar.send(port, b)
    settle(t, sent + len(bad))
    t.wait(50)
    assert t.track_info()["updates"] == before, "no guessed measurement"
    refused = [e.data["reason"] for e in t.log.select("ingest_refused")]
    assert len(refused) == len(bad), refused


def test_the_feed_keeps_running_while_the_edge_is_cut_off(site):
    t, port, radar, adsb = site
    sent = play(t, port, radar, adsb, range(3))
    settle(t, sent)
    t0 = t.now
    t.cut_backhaul()
    t.wait(400)
    assert t.first_status("ISOLATED", after=t0) is not None
    before = t.track_info()["updates"]
    sent = play(t, port, radar, adsb, range(3, 6), sent)
    settle(t, sent)
    assert t.track_info()["updates"] > before, "tracks kept updating from the live feed"


def test_one_source_per_sensor_and_one_sensor_per_source(edge):
    a, b = Sensor(), Sensor()
    try:
        call(edge, "feed_bind", sac=0, sic=1, source=a.source)
        with pytest.raises(ServiceError, match="already bound"):
            call(edge, "feed_bind", sac=0, sic=2, source=a.source)
        with pytest.raises(ServiceError, match="already bound"):
            call(edge, "feed_bind", sac=0, sic=1, source=b.source)
        with pytest.raises(ServiceError, match="source"):
            call(edge, "feed_bind", sac=0, sic=3, source="not an address")
    finally:
        a.close()
        b.close()
