"""SP-4 measurement: how long a JetStream write takes to be confirmed, by replica layout.

Runs three local nats-server processes as a JetStream cluster. Every route between two servers
goes through a small TCP proxy that adds half the chosen round trip in each direction, so a
"region" is just a delay between servers. Synthetic payloads only (G-4).

    python3 docs/spikes/sp4/commit_latency.py            # all layouts, prints a table and JSON

Layouts (round trips from AWS published figures, see SP-4 section 3):
  R1           one server, no replication (the floor)
  R3-region    three servers in one region (no added delay)
  2+1 stretch  two servers in region A, one in region B 35 ms away
  1+2 stretch  one in region A (the writer), two in region B 35 ms away
  3 regions    A, B 12 ms away, C 35 ms away; one server each

Then it stops region B in the 1+2 and 3-region layouts and tries to write, to show which
layouts keep writing when a region is lost.
"""

import asyncio
import json
import os
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time

import nats

PAYLOAD = b'{"kind":"track_write","synthetic":true,"pad":"' + b"x" * 1900 + b'"}'
WRITES = 400


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class DelayProxy:
    """Forwards TCP to a target, delaying every chunk by `one_way_ms`, in order."""

    def __init__(self, target_port: int, one_way_ms: float):
        self.target_port, self.delay = target_port, one_way_ms / 1000
        self.port = free_port()
        self.server = None

    async def start(self):
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", self.port)

    async def _pipe(self, r, w):
        q: asyncio.Queue = asyncio.Queue()

        async def writer():
            while True:
                due, data = await q.get()
                if data is None:
                    break
                wait = due - time.monotonic()
                if wait > 0:
                    await asyncio.sleep(wait)
                try:
                    w.write(data)
                    await w.drain()
                except Exception:
                    break
            try:
                w.close()
            except Exception:
                pass

        t = asyncio.create_task(writer())
        try:
            while data := await r.read(65536):
                q.put_nowait((time.monotonic() + self.delay, data))
        except Exception:
            pass
        q.put_nowait((0, None))
        await t

    async def _handle(self, r, w):
        try:
            tr, tw = await asyncio.open_connection("127.0.0.1", self.target_port)
        except Exception:
            w.close()
            return
        await asyncio.gather(self._pipe(r, tw), self._pipe(tr, w))

    def close(self):
        if self.server:
            self.server.close()


class Cluster:
    def __init__(self, regions: list[str], rtt_ms: dict[tuple[str, str], float]):
        self.regions = regions  # region of each server, in order
        self.rtt = rtt_ms
        self.dir = tempfile.mkdtemp(prefix="sp4-")
        self.client_ports = [free_port() for _ in regions]
        self.cluster_ports = [free_port() for _ in regions]
        self.procs: list[subprocess.Popen | None] = [None] * len(regions)
        self.proxies: list[DelayProxy] = []

    def _rtt(self, a: str, b: str) -> float:
        return 0.0 if a == b else self.rtt.get((a, b), self.rtt.get((b, a), 0.0))

    async def start(self):
        n = len(self.regions)
        routes: list[list[int]] = [[] for _ in range(n)]
        if n > 1:
            for i in range(n):
                for j in range(n):
                    if i != j:
                        p = DelayProxy(self.cluster_ports[j], self._rtt(self.regions[i], self.regions[j]) / 2)
                        await p.start()
                        self.proxies.append(p)
                        routes[i].append(p.port)
        for i in range(n):
            self._spawn(i, routes[i])
        await asyncio.sleep(1.5 if n > 1 else 0.3)

    def _spawn(self, i: int, routes: list[int]):
        cfg = os.path.join(self.dir, f"s{i}.conf")
        store = os.path.join(self.dir, f"js{i}")
        lines = [
            f"server_name: s{i}",
            f"listen: 127.0.0.1:{self.client_ports[i]}",
            f'jetstream {{ store_dir: "{store}" }}',
        ]
        if len(self.regions) > 1:
            # Advertise a dead address so servers never find each other except through the
            # delaying proxies (no implicit routes that skip the "region" delay).
            r = ",".join(f'"nats-route://127.0.0.1:{p}"' for p in routes)
            lines.append(
                f'cluster {{ name: sp4, listen: 127.0.0.1:{self.cluster_ports[i]}, '
                f'advertise: "127.0.0.1:1", routes: [{r}] }}'
            )
        open(cfg, "w").write("\n".join(lines) + "\n")
        self.procs[i] = subprocess.Popen(
            ["nats-server", "-c", cfg], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )

    def stop_region(self, region: str):
        for i, r in enumerate(self.regions):
            if r == region and self.procs[i]:
                self.procs[i].kill()
                self.procs[i].wait()
                self.procs[i] = None

    def close(self):
        for p in self.procs:
            if p:
                p.kill()
                p.wait()
        for p in self.proxies:
            p.close()
        shutil.rmtree(self.dir, ignore_errors=True)


async def wait_leader_on(js, nc, stream: str, want: str, tries: int = 40) -> str:
    leader = ""
    for _ in range(tries):
        try:
            info = await js.stream_info(stream)
            leader = info.cluster.leader if info.cluster else "s0"
        except Exception:
            await asyncio.sleep(0.25)
            continue
        if leader == want:
            return leader
        try:
            await nc.request(f"$JS.API.STREAM.LEADER.STEPDOWN.{stream}", b"", timeout=2)
        except Exception:
            pass
        await asyncio.sleep(0.5)
    return leader


async def measure(name: str, regions: list[str], rtt: dict, replicas: int, lose: str | None = None):
    c = Cluster(regions, rtt)
    await c.start()
    try:
        nc = await nats.connect(f"nats://127.0.0.1:{c.client_ports[0]}", connect_timeout=5)
        js = nc.jetstream(timeout=5)
        for _ in range(20):
            try:
                await js.add_stream(name="STATE", subjects=["state.>"], num_replicas=replicas)
                break
            except Exception:
                await asyncio.sleep(0.5)
        leader = await wait_leader_on(js, nc, "STATE", "s0") if replicas > 1 else "s0"
        for _ in range(20):  # warm up
            await js.publish("state.w", PAYLOAD)
        lat = []
        for _ in range(WRITES):
            t0 = time.perf_counter()
            await js.publish("state.w", PAYLOAD)
            lat.append((time.perf_counter() - t0) * 1000)
        lat.sort()
        row = {
            "layout": name,
            "replicas": replicas,
            "leader": leader,
            "p50_ms": round(statistics.median(lat), 2),
            "p99_ms": round(lat[int(len(lat) * 0.99) - 1], 2),
            "max_ms": round(lat[-1], 2),
        }
        if lose:
            c.stop_region(lose)
            await asyncio.sleep(1.0)
            t0 = time.perf_counter()
            try:
                await js.publish("state.w", PAYLOAD, timeout=3)
                row[f"write_after_losing_{lose}"] = f"confirmed in {(time.perf_counter() - t0) * 1000:.0f} ms"
            except Exception as e:
                row[f"write_after_losing_{lose}"] = f"NOT confirmed ({type(e).__name__} after {(time.perf_counter() - t0):.1f} s)"
        await nc.close()
        return row
    finally:
        c.close()


async def main():
    if not shutil.which("nats-server"):
        sys.exit("nats-server not found")
    ab, ac, bc = ("A", "B"), ("A", "C"), ("B", "C")
    rows = [
        await measure("R1", ["A"], {}, 1),
        await measure("R3-region", ["A", "A", "A"], {}, 3),
        await measure("2+1 stretch (B 35 ms)", ["A", "A", "B"], {ab: 35}, 3, lose="B"),
        await measure("1+2 stretch (B 35 ms)", ["A", "B", "B"], {ab: 35}, 3, lose="B"),
        await measure("3 regions (B 12 ms, C 35 ms)", ["A", "B", "C"], {ab: 12, ac: 35, bc: 35}, 3, lose="B"),
    ]
    for r in rows:
        print(
            f"{r['layout']:<32} p50 {r['p50_ms']:>7} ms  p99 {r['p99_ms']:>7} ms  max {r['max_ms']:>7} ms"
            + "".join(f"  | {k}: {v}" for k, v in r.items() if k.startswith("write_after"))
        )
    print(json.dumps(rows, indent=1))


if __name__ == "__main__":
    asyncio.run(main())
