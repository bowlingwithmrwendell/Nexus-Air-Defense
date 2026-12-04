"""#457: a standby that is held up does not take over a healthy primary (N-7, blueprint 4.2).

A shared or virtual host can stop a process for a moment (scheduler, hypervisor steal). Before
#457, a standby paused for about 170 ms or more read its own pause as the primary's silence: it
fenced a healthy primary and took the site, 10 times in 10 (HZ-4's probe at 750 tracks). The
heartbeats had been arriving all along, waiting in the standby's socket.

Now each heartbeat counts from when it arrived (the kernel's timestamp, SO_TIMESTAMPNS), and
every heartbeat already queued is read before the detector decides. A primary that really goes
silent is still declared failed at 3 intervals + grace after its last heartbeat (4.2): the
last test here pauses the primary instead, and checks the same timing as TC-4.2-01.

The pause is SIGSTOP / SIGCONT of the host's process (POSIX only). Synthetic traffic only.
"""
from __future__ import annotations

import os
import signal
import time

import pytest

from nexus_harness.services import CHANNEL, NODE_A, NODE_B, ServicesTarget
from nexus_harness.target import Unsupported

SEED, COUNT = 11, 25

pytestmark = pytest.mark.skipif(not hasattr(signal, "SIGSTOP"), reason="needs SIGSTOP (POSIX)")


@pytest.fixture
def pair():
    try:
        t = ServicesTarget(cluster=True)
    except Unsupported as exc:
        pytest.skip(f"N+1 pair not available: {exc}")
    yield t
    t.close()


def pause(t: ServicesTarget, node: str, ms: int) -> int:
    """Stops `node`'s process for `ms`, then lets it run on. Returns how long it was held."""
    pid = t.services[CHANNEL[node]].proc.pid
    a = time.monotonic()
    os.kill(pid, signal.SIGSTOP)
    try:
        time.sleep(ms / 1000)
    finally:
        os.kill(pid, signal.SIGCONT)
    return round((time.monotonic() - a) * 1000)


def feed(t, scans):
    for k in scans:
        r = t.ingest_at(t.vip_owner, SEED, COUNT, float(k))
        assert r.get("refused_blocks", 0) == 0 and "refused" not in r, r


def test_heartbeat_arrival_is_stamped_by_the_kernel(pair):
    st = pair.cluster_status(NODE_B)
    if st.get("heartbeat_rx_stamp") != "kernel":
        # Allowed by #457 (fallback to the receive time), but then a paused standby can still
        # misjudge; it must be said, not hidden.
        pytest.skip(f"no kernel timestamps on this host: {st.get('heartbeat_rx_stamp')}")
    pair.wait(1)
    stamps = [e.data for e in pair.log.select("heartbeat_rx_stamp")]
    assert stamps and stamps[0]["stamp"] == "kernel"


@pytest.mark.parametrize("ms", [200, 400])
def test_a_paused_standby_does_not_take_over_a_healthy_primary(pair, ms):
    feed(pair, range(3))
    t0 = pair.now
    held = pause(pair, NODE_B, ms)
    pair.wait(300)
    assert held >= ms
    take = pair.log.first("takeover", after=t0)
    assert take is None, f"standby paused {held} ms took over a healthy primary"
    assert pair.log.first("failure_detected", after=t0) is None
    assert pair.vip_owner == NODE_A and pair.role(NODE_A) == "primary" and not pair.fenced(NODE_A)
    # The pair carries on as before: the standby still follows the primary.
    feed(pair, [3])
    assert pair.cluster_status(NODE_B)["role"] == "standby"


def test_a_paused_primary_is_still_taken_over_on_time(pair, cfg):
    """A primary that stops sending is silent, whatever the reason: 4.2 applies unchanged."""
    n2 = cfg["n_plus_1"]
    feed(pair, range(3))
    t0 = pair.now
    pid = pair.services[CHANNEL[NODE_A]].proc.pid
    os.kill(pid, signal.SIGSTOP)
    try:
        last = pair.last_heartbeat_ms()
        time.sleep(0.6)
        pair.wait(1)
    finally:
        # Fenced by the BMC (killed) once the standby took over; continue it if it was not.
        try:
            os.kill(pid, signal.SIGCONT)
        except ProcessLookupError:
            pass
    det = pair.log.first("failure_detected", after=t0)
    take = pair.log.first("takeover", after=t0)
    assert det is not None and take is not None, "a silent primary was not taken over"
    # Detection at the 3rd missed heartbeat after the last one received, as TC-4.2-01.
    assert det.t_ms - last == n2["heartbeat_interval_ms"] * n2["missed_heartbeats"]
    assert take.t_ms - det.t_ms <= n2["takeover_ms_max"]
    assert pair.vip_owner == NODE_B


def test_a_primary_that_dies_while_the_standby_is_paused_is_caught_when_it_resumes(pair, cfg):
    """The drain must never make a dead primary look alive for longer than it was.

    The standby is held up; while it is, the primary stops for good. Its last heartbeats wait in
    the standby's socket. Counted from when they arrived, the primary has already been silent
    longer than 3 intervals + grace when the standby runs again, so it takes over at once.
    (Counted from when they were read, or later, the takeover would come up to ~170 ms late.)
    """
    n2 = cfg["n_plus_1"]
    origin = float(pair._edge_env["NAD_CLOCK_ORIGIN_UNIX_MS"])
    feed(pair, range(3))
    t0 = pair.now
    a, b = (pair.services[CHANNEL[n]].proc.pid for n in (NODE_A, NODE_B))
    os.kill(b, signal.SIGSTOP)
    try:
        time.sleep(0.1)
        os.kill(a, signal.SIGSTOP)                 # the primary dies while the standby is held
        stopped_ms = time.time() * 1000 - origin
        time.sleep(0.3)
    finally:
        os.kill(b, signal.SIGCONT)
    resumed_ms = time.time() * 1000 - origin
    time.sleep(0.4)
    try:
        os.kill(a, signal.SIGCONT)                 # if it was not fenced; it stays a dead host
    except ProcessLookupError:
        pass
    pair.wait(1)
    det = pair.log.first("failure_detected", after=t0)
    take = pair.log.first("takeover", after=t0)
    assert det is not None and take is not None, "the dead primary was not taken over"
    # The last heartbeat counted arrived before the primary stopped, not when it was read.
    assert det.data["last_heartbeat_ms"] <= stopped_ms + 5, (det.data, stopped_ms)
    # So the takeover follows the standby's resumption at once, well inside one interval.
    assert take.t_ms - resumed_ms <= n2["heartbeat_interval_ms"], (take.t_ms, resumed_ms)
    assert pair.vip_owner == NODE_B
