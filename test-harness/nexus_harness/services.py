"""`ServicesTarget` - the real Rust services, driven through their test-only control channel (F-5).

    pytest --target=services                         # uses target/debug/nexus-{edge,core}
    NEXUS_BIN_DIR=target/release pytest --target=services

The services must be built with the `harness` feature, which is OFF in normal builds:

    cargo build --workspace --features nexus-edge/harness,nexus-core/harness

Each service runs as a child process. Requests and replies are JSON lines on its
stdin/stdout (protocol in crates/harness-control). No network port is opened and no
credential is sent, so nothing outside this test run can reach the channel.

Every service reports its capabilities on start-up (`hello`). A test that needs a
capability no service reports raises `Unsupported`, which the runner shows as a skip naming
that capability. As Features 1-4 add behaviour to the services, the same tests start running
against them with no test changes.
"""
from __future__ import annotations

import json
import os
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import weakref
from pathlib import Path
from typing import Any

from .events import EventLog
from .target import Target, Unsupported

REPO_ROOT = Path(__file__).resolve().parents[2]
SERVICES = ("nexus-edge", "nexus-core")
PROTOCOL_VERSION = 1
MAX_WAIT_MS = 60_000  # same limit the services enforce (crates/harness-control)


# N-4: what the services need to reach the key store. The PIN is the CI throwaway token's.
KEYSTORE_ENV = ("NAD_PKCS11_MODULE", "NAD_TOKEN_LABEL", "SOFTHSM2_CONF", "SOFTHSM_USER_PIN")

# N-7: the site's two edge hosts. Each is the normal edge binary in its own process.
NODE_A, NODE_B = "edge-us-sw-04a", "edge-us-sw-04b"
CHANNEL = {NODE_A: "nexus-edge", NODE_B: "nexus-edge-b"}


# OP-1 (#294): every node needs a signed mode configuration or it refuses to start. The
# harness makes a throwaway mode key per run and signs one configuration per node. All harness
# feeds are simulated (SIM flag set), so the default is TRAINING; OPERATIONAL refuses them.
EDGE_NODE_ID, CORE_NODE_ID = "EDGE-US-SW-04", "CORE-01"


def sign_mode(key: Any, node_id: str, mode: str, set_by: str = "harness.operator") -> bytes:
    """A mode configuration file, signed with `key` (a cryptography P-256 private key)."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    text = json.dumps({"node_id": node_id, "mode": mode, "set_by": set_by,
                       "issued_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
    sig = key.sign(text.encode(), ec.ECDSA(hashes.SHA256()))
    return json.dumps({"config": text, "signature": sig.hex()}).encode()


def sign_insider(key: Any, node_id: str, track_overrides: int, window_s: int,
                 set_by: str = "sec.lead") -> bytes:
    """HZ-3: insider thresholds, signed with `key` (the node's configuration key, as the mode)."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    text = json.dumps({"node_id": node_id, "insider_track_overrides": track_overrides,
                       "insider_window_s": window_s, "set_by": set_by,
                       "issued_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
    sig = key.sign(text.encode(), ec.ECDSA(hashes.SHA256()))
    return json.dumps({"config": text, "signature": sig.hex()}).encode()


def mode_key() -> Any:
    from cryptography.hazmat.primitives.asymmetric import ec

    return ec.generate_private_key(ec.SECP256R1())


def mode_key_hex(key: Any) -> str:
    from cryptography.hazmat.primitives import serialization

    return key.public_key().public_bytes(serialization.Encoding.X962,
                                         serialization.PublicFormat.UncompressedPoint).hex()


class _Bmc:
    """N-8: the site's BMC, simulated. `power_off` puts the host on the fence list and kills its
    process outright; only the harness (a person at the BMC console) takes a host off the list.

    Real BMC/IPMI, with its own credentials from the key store, comes with deployment.
    """

    def __init__(self, target: "ServicesTarget") -> None:
        self.t = target
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.1)
        self.port = self.sock.getsockname()[1]
        self.requests: list[dict] = []
        # Faults: "silent" = no answer (unplugged, its network down); "refuses" = answers that
        # it could not power the host off.
        self.fault: str | None = None
        self._stop = False
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def fence_dir(self) -> str:
        d = os.path.join(self.t._vip_dir or "", "fenced")
        os.makedirs(d, exist_ok=True)
        return d

    def fenced(self, node: str) -> bool:
        return os.path.exists(os.path.join(self.fence_dir(), node))

    def power_off(self, node: str, by: str) -> None:
        path = os.path.join(self.fence_dir(), node)
        with open(path + ".tmp", "w") as fh:
            fh.write(f"fenced by {by}\n")
        os.replace(path + ".tmp", path)
        self.t._dead.add(node)
        ch = self.t.services.get(CHANNEL[node])
        if ch and ch.proc.poll() is None:
            ch.proc.kill()
            ch.proc.wait()

    def unfence(self, node: str) -> None:
        try:
            os.remove(os.path.join(self.fence_dir(), node))
        except FileNotFoundError:
            pass

    def _serve(self) -> None:
        while not self._stop:
            try:
                data, addr = self.sock.recvfrom(2048)
            except (socket.timeout, OSError):
                continue
            try:
                req = json.loads(data)
            except ValueError:
                continue
            self.requests.append(req)
            if self.fault == "silent":
                continue
            node = req.get("node")
            if req.get("op") != "power_off" or node not in CHANNEL:
                continue
            if self.fault == "refuses":
                reply = {"node": node, "nonce": req.get("nonce"), "power": "on", "fenced": False}
            else:
                self.power_off(node, str(req.get("by")))
                reply = {"node": node, "nonce": req.get("nonce"), "power": "off", "fenced": True}
            self.sock.sendto(json.dumps(reply).encode(), addr)

    def close(self) -> None:
        self._stop = True
        self._thread.join(timeout=1)
        self.sock.close()


def _free_port(kind: int) -> int:
    with socket.socket(socket.AF_INET, kind) as sk:
        sk.bind(("127.0.0.1", 0))
        return sk.getsockname()[1]


class ServiceError(RuntimeError):
    """The service answered with an error, broke the protocol or exited."""


class _Channel:
    """One running service and its JSON-lines control channel."""

    def __init__(self, binary: Path, env: dict[str, str] | None = None) -> None:
        if not binary.is_file():
            raise Unsupported(
                f"service binary {binary} (build with: cargo build --workspace "
                "--features nexus-edge/harness,nexus-core/harness)"
            )
        self.binary = binary
        self.proc = subprocess.Popen(
            [str(binary), "--harness"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            # Nothing else leaks into the service; a test may name extra settings explicitly.
            env={"PATH": os.environ.get("PATH", ""), **(env or {})},
        )
        self._next_id = 0
        self._finalizer = weakref.finalize(self, _stop, self.proc)

    def call(self, op: str, **args: Any) -> Any:
        self._next_id += 1
        req = {"id": self._next_id, "op": op, **args}
        assert self.proc.stdin and self.proc.stdout
        try:
            self.proc.stdin.write(json.dumps(req) + "\n")
            self.proc.stdin.flush()
        except BrokenPipeError:
            raise ServiceError(f"{self.binary.name} exited: {self._stderr()}") from None
        line = self.proc.stdout.readline()
        if not line:
            raise ServiceError(f"{self.binary.name} exited: {self._stderr()}")
        reply = json.loads(line)
        if reply.get("id") != req["id"]:
            raise ServiceError(f"{self.binary.name}: reply id {reply.get('id')} != {req['id']}")
        if reply.get("ok"):
            return reply.get("result")
        if "unsupported" in reply:
            raise Unsupported(f"{reply['unsupported']} on {self.binary.name}")
        raise ServiceError(f"{self.binary.name}: {reply.get('error')}")

    def _stderr(self) -> str:
        try:
            self.proc.wait(timeout=2)
            return (self.proc.stderr.read() if self.proc.stderr else "").strip() or f"exit {self.proc.returncode}"
        except subprocess.TimeoutExpired:
            return "no reply"

    def close(self) -> None:
        self._finalizer()


def _stop(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        try:
            if proc.stdin:
                proc.stdin.write('{"id":0,"op":"shutdown"}\n')
                proc.stdin.flush()
            proc.wait(timeout=2)
        except Exception:
            proc.kill()
            proc.wait()


class ServicesTarget(Target):
    kind = "services"

    def __init__(self, bin_dir: str | Path | None = None, tracks: int | None = None,
                 edge_env: dict[str, str] | None = None, keystore: bool = False,
                 cluster: bool = False, mode: str = "TRAINING", core_mode: str | None = None,
                 mode_files: dict[str, bytes | None] | None = None,
                 mode_signing_key: Any = None, core_env: dict[str, str] | None = None,
                 core_pair: bool = False, own_key_stores: bool = False) -> None:
        if tracks is not None:
            raise Unsupported("track load injection")
        # N-4: only a test that asks gets the key store settings, passed explicitly to the edge
        # and the core (which share the one SoftHSM token in CI; ADR-008).
        # N-7: the N+1 pair signs its heartbeats with a key-store key, so it needs the store.
        self._ks_env: dict[str, str] = {}
        self._paired = False
        self._dead: set[str] = set()
        self._vip_dir: str | None = None
        self._bmc: _Bmc | None = None
        self._attest_fault: dict[str, bool] = {}
        # HZ-5: per host settings (each host's own key store), by channel name.
        self._host_env: dict[str, dict[str, str]] = {}
        self._hsm_dir: str | None = None
        # RH-1: set by a test that has started the site's neighbours; then losing both hosts
        # is a scenario this target can run (4.5), not a gap.
        self.neighbours_up = False
        if keystore or cluster:
            missing = [k for k in KEYSTORE_ENV if not os.environ.get(k)]
            if missing:
                raise Unsupported(f"key store not configured for this run ({', '.join(missing)})")
            self._ks_env = {k: os.environ[k] for k in KEYSTORE_ENV}
        if own_key_stores:
            self._own_key_stores()
        bin_dir = Path(bin_dir or os.environ.get("NEXUS_BIN_DIR") or REPO_ROOT / "target" / "debug")
        if not bin_dir.is_absolute():
            bin_dir = REPO_ROOT / bin_dir
        self.log = EventLog()
        self._bin_dir = bin_dir
        self._edge_env = dict(edge_env or {})
        self._core_env = dict(core_env or {})  # PM-6: e.g. the approved health model
        # OP-1: signed mode configurations (a test may replace either file, or leave it out).
        self._mode_dir = tempfile.mkdtemp(prefix="nad-mode-")
        self.mode_key = mode_signing_key or mode_key()
        files = {"nexus-edge": sign_mode(self.mode_key, EDGE_NODE_ID, mode),
                 "nexus-core": sign_mode(self.mode_key, CORE_NODE_ID, core_mode or mode)}
        files.update(mode_files or {})
        self._mode_env: dict[str, dict[str, str]] = {}
        for name, body in files.items():
            env = {"NAD_MODE_KEY": mode_key_hex(self.mode_key)}
            if body is not None:
                path = os.path.join(self._mode_dir, f"{name}.mode.json")
                with open(path, "wb") as f:
                    f.write(body)
                env["NAD_MODE_CONFIG"] = path
            self._mode_env[name] = env
        self.services: dict[str, _Channel] = {}
        self.info: dict[str, dict[str, Any]] = {}
        # The simulator starts warmed up with baseline traffic; these services carry none until
        # a test feeds them. Track counts are a named skip until then, never a misleading 0.
        self._fed = False
        # CORE-3: two cores over a three-server state store (ADR-016/017).
        self._core_pair = False
        self._nats: list[subprocess.Popen | None] = []
        self._nats_dir: str | None = None
        self._core_dead: set[str] = set()
        self._core_acked: dict[str, list[str]] = {}
        self._core_audit: list[dict] = []      # CORE-4: failover decisions (security.audit.v1)
        try:
            if cluster or core_pair:
                # Both hosts count from one clock origin, so their times compare.
                self._edge_env.setdefault("NAD_CLOCK_ORIGIN_UNIX_MS", repr(time.time() * 1000.0))
            for name in SERVICES:
                self._start(name)
            if cluster:
                self._pair()
            if core_pair:
                self._start_core_pair()
        except BaseException:
            self.close()
            raise

    def _start(self, name: str, binary: str | None = None) -> None:
        edge = (binary or name) == "nexus-edge"
        env = {**self._ks_env, **self._mode_env["nexus-edge" if edge else "nexus-core"],
               **(self._edge_env if edge else self._core_env), **self._host_env.get(name, {})}
        ch = _Channel(self._bin_dir / (binary or name), env or None)
        self.services[name] = ch
        hello = ch.call("hello")
        if hello.get("protocol") != PROTOCOL_VERSION:
            raise ServiceError(f"{name}: protocol {hello.get('protocol')}, harness expects {PROTOCOL_VERSION}")
        self.info[name] = hello

    def restart_edge(self, edge_env: dict[str, str] | None = None) -> None:
        """Stops the edge service and starts it again (A-9b). Its clock and events start over."""
        self.services["nexus-edge"].close()
        if edge_env is not None:
            self._edge_env = dict(edge_env)
        self.log = EventLog()
        self._start("nexus-edge")

    # ---- plumbing ------------------------------------------------------------------------
    def capabilities(self, service: str) -> set[str]:
        return set(self.info[service]["capabilities"])

    def _need(self, service: str, capability: str) -> _Channel:
        if capability not in self.capabilities(service):
            raise Unsupported(f"{capability} on {service}")
        if service == "nexus-edge" and self._paired:
            # N-7: "the edge" is the host the site's virtual IP points at, while it is up.
            return self._edge_channel()
        return self.services[service]

    # ---- N-7: the N+1 pair ---------------------------------------------------------------
    def _pair(self) -> None:
        """Starts host B as standby to host A, before any traffic (it replicates from input 1)."""
        from .config import targets
        n2 = targets()["n_plus_1"]
        if "cluster_roles" not in self.capabilities("nexus-edge"):
            raise Unsupported("cluster_roles on nexus-edge")
        self._start(CHANNEL[NODE_B], binary="nexus-edge")
        self._vip_dir = tempfile.mkdtemp(prefix="nad-vip-")
        hb = {NODE_A: _free_port(socket.SOCK_DGRAM), NODE_B: _free_port(socket.SOCK_DGRAM)}
        self._hb_ports = hb
        self._bmc = _Bmc(self)
        common = {"vip_file": os.path.join(self._vip_dir, "vip"), "rep_port": _free_port(socket.SOCK_STREAM),
                  "interval_ms": n2["heartbeat_interval_ms"], "misses": n2["missed_heartbeats"],
                  "bmc_port": self._bmc.port}
        self._common = common
        for node, peer, role in ((NODE_A, NODE_B, "primary"), (NODE_B, NODE_A, "standby")):
            if self._hsm_dir and node == NODE_B:
                # HZ-5: the key ceremony (ADR-008) puts the site's heartbeat key on both
                # hosts' key stores; here, a copy of host A's token made after A created it.
                shutil.copytree(self._token_dir(NODE_A), self._token_dir(NODE_B), dirs_exist_ok=True)
            self.services[CHANNEL[node]].call(
                "cluster_start", node=node, peer=peer, role=role, hb_port=hb[node],
                peer_hb_port=hb[peer], generate=(role == "primary"), **common)
        self._paired = True
        deadline = time.monotonic() + 3.0
        while True:
            st = self._status(NODE_B)
            if st["last_heartbeat_ms"] is not None and st["rep_connected"]:
                break
            if time.monotonic() > deadline:
                raise ServiceError(f"standby did not pair with the primary: {st}")
            time.sleep(0.01)

    def _alive(self) -> list[str]:
        return [n for n in (NODE_A, NODE_B) if n not in self._dead]

    def _status(self, node: str) -> dict:
        return self.services[CHANNEL[node]].call("cluster_status")

    def _edge_channel(self) -> _Channel:
        owner = self._vip_file_owner()
        node = owner if owner in self._alive() else (self._alive() or [None])[0]
        if node is None:
            raise Unsupported("losing both edge hosts: the services target has no neighbor site (DD-04, 4.5)")
        return self.services[CHANNEL[node]]

    def _vip_file_owner(self) -> str | None:
        # The simulated network: the last host to claim the address is the one it reaches.
        try:
            with open(os.path.join(self._vip_dir or "", "vip")) as fh:
                return fh.read().strip() or None
        except FileNotFoundError:
            return None

    def _node(self, node: str) -> _Channel:
        if not self._paired:
            raise Unsupported("cluster_roles on nexus-edge (start the target with cluster=True)")
        if node not in CHANNEL:
            raise ServiceError(f"no edge host {node!r} (hosts: {NODE_A}, {NODE_B})")
        if node in self._dead:
            raise ServiceError(f"{node} is powered off")
        return self.services[CHANNEL[node]]

    def close(self) -> None:
        for proc in getattr(self, "_nats", []):
            if proc and proc.poll() is None:
                proc.kill()
                proc.wait()
        if getattr(self, "_nats_dir", None):
            shutil.rmtree(self._nats_dir, ignore_errors=True)
            self._nats_dir = None
        if self._bmc:
            self._bmc.close()
        for ch in self.services.values():
            ch.close()
        if self._vip_dir:
            shutil.rmtree(self._vip_dir, ignore_errors=True)
            self._vip_dir = None
        if getattr(self, "_hsm_dir", None):
            shutil.rmtree(self._hsm_dir, ignore_errors=True)
            self._hsm_dir = None
        if getattr(self, "_mode_dir", None):
            shutil.rmtree(self._mode_dir, ignore_errors=True)
            self._mode_dir = None

    # ---- clock (real time, read from the edge service) -----------------------------------
    @property
    def now(self) -> int:
        return int(self._need("nexus-edge", "clock").call("now")["now_ms"])

    def wait(self, ms: int, step: int = 10) -> None:
        if ms > MAX_WAIT_MS:
            # Real time cannot be fast-forwarded: soak and 72 h buffer runs belong on staging.
            raise Unsupported(f"real-time wait of {int(ms)} ms (services limit {MAX_WAIT_MS} ms)")
        if self._paired:
            # Not on a host that may be powered off part-way; both share one clock.
            time.sleep(ms / 1000.0)
        else:
            self._need("nexus-edge", "clock").call("wait", ms=int(ms))
        self._pull_events()

    # ---- events: status changes, health records and alerts raised inside the services ----
    def _pull_events(self) -> None:
        """Copies every event the edge raised since the last pull into `self.log`.

        Events carry the service's own time (`t_ms`, same clock as `now`), so a test measures
        when the service changed state, not when the harness happened to ask.
        """
        self._pull_core_events()
        if "events" not in self.capabilities("nexus-edge"):
            return
        if self._paired:
            # N-7: both hosts, merged in time order; each event names the host that raised it.
            batch = []
            for node in self._alive():
                try:
                    evs = self.services[CHANNEL[node]].call("events")["events"]
                except ServiceError:
                    if node in self._dead:
                        continue  # powered off by the BMC while we asked: its events went with it
                    raise
                for ev in evs:
                    batch.append((int(ev["t_ms"]), node, ev))
            batch.sort(key=lambda b: b[0])
            for t_ms, node, ev in batch:
                data = {k: v for k, v in ev.items() if k not in ("kind", "t_ms")}
                self.log.emit(t_ms, node, ev["kind"], **data)
            return
        for ev in self.services["nexus-edge"].call("events")["events"]:
            data = {k: v for k, v in ev.items() if k not in ("kind", "t_ms")}
            self.log.emit(int(ev["t_ms"]), "nexus-edge", ev["kind"], **data)

    # ---- CORE-3: the two-core pair over the state store (ADR-016, ADR-017) ---------------
    # Site 1 holds core A and store server 0, site 2 core B and server 1, the third site
    # server 2 (CORE-7). The store runs on loopback without TLS here; mutual TLS between
    # the store's servers and clients is tested in crates/core-state/tests/sites.rs.
    CORES = {"CORE-A": ("nexus-core", 0), "CORE-B": ("nexus-core-b", 1)}
    RAFT_MEMBERS = {"CORE-REGION-1": 0, "CORE-REGION-2": 1, "CORE-REGION-3": 2}
    SESSION = "harness-operator-session"
    # CORE-5: the restored primary's stable period before failback (60 s in service; time-
    # compressed here as ADR-011 does, so TC-4.3-08 runs in seconds).
    FAILBACK_STABLE_MS = 2_000

    def _start_core_pair(self) -> None:
        if "core_failover" not in self.capabilities("nexus-core"):
            raise Unsupported("core_failover on nexus-core")
        nats = os.environ.get("NATS_SERVER") or shutil.which("nats-server")
        if not nats:
            raise Unsupported("nats-server for the core state store (CORE-3)")
        self._nats_bin = nats
        self._nats_dir = tempfile.mkdtemp(prefix="nad-core-store-")
        ports = [_free_port(socket.SOCK_STREAM) for _ in range(3)]
        routes = [_free_port(socket.SOCK_STREAM) for _ in range(3)]
        self._nats_ports = ports
        self._nats_confs = []
        tag = os.path.basename(self._nats_dir).replace("-", "")
        for i in range(3):
            others = ", ".join(f'"nats-route://127.0.0.1:{routes[j]}"' for j in range(3) if j != i)
            conf = os.path.join(self._nats_dir, f"s{i}.conf")
            with open(conf, "w") as f:
                f.write(f"server_name: {tag}-s{i}\nlisten: 127.0.0.1:{ports[i]}\n"
                        f"jetstream {{ store_dir: \"{self._nats_dir}/js{i}\" }}\n"
                        f"cluster {{ name: {tag}, listen: 127.0.0.1:{routes[i]}, routes: [{others}] }}\n")
            self._nats_confs.append(conf)
            self._nats.append(None)
        for i in range(3):
            self._nats_up(i)
        self._start("nexus-core-b", binary="nexus-core")
        for core in self.CORES:
            self._failover_start(core)
        deadline = time.monotonic() + 30.0
        while True:
            roles = {c: self._core_role(c) for c in self.CORES}
            ready = all(self._core(c).call("failover_status")["ready"] for c in self.CORES)
            # Core A is the primary, but if it is slow to start, core B takes the lease after
            # its 10 s grace: either way, one core active and the other standing by.
            if sorted(str(r) for r in roles.values()) == ["ACTIVE", "STANDBY"] and ready:
                break
            if time.monotonic() > deadline:
                raise ServiceError(f"core pair did not settle: {roles}")
            time.sleep(0.05)
        self._core_pair = True
        # One operator signed in before anything fails (TC-4.3-01: no re-login after).
        active = next(c for c, r in roles.items() if r == "ACTIVE")
        self._core(active).call("session_open", token=self.SESSION, operator="op-harness")
        deadline = time.monotonic() + 10.0
        while not all(self._core(c).call("session_valid", token=self.SESSION)["valid"]
                      for c in self.CORES):
            if time.monotonic() > deadline:
                raise ServiceError("operator session did not reach both cores")
            time.sleep(0.02)

    def _failover_start(self, core: str) -> None:
        """Starts one core's failover node. CORE-A is the primary; each core connects to its
        own site's store server first."""
        ch, site = self.CORES[core]
        peer = "CORE-B" if core == "CORE-A" else "CORE-A"
        urls = [f"nats://127.0.0.1:{self._nats_ports[(site + k) % 3]}" for k in range(3)]
        origin = float(self._edge_env["NAD_CLOCK_ORIGIN_UNIX_MS"])
        self.services[ch].call("failover_start", core_id=core, peer_id=peer,
                               primary=(core == "CORE-A"), urls=urls,
                               clock_origin_unix_ms=origin,
                               failback_stable_ms=self.FAILBACK_STABLE_MS)

    def _nats_up(self, i: int) -> None:
        proc = subprocess.Popen([self._nats_bin, "-c", self._nats_confs[i]],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 10.0
        while True:
            try:
                socket.create_connection(("127.0.0.1", self._nats_ports[i]), timeout=0.2).close()
                break
            except OSError:
                if proc.poll() is not None or time.monotonic() > deadline:
                    raise ServiceError(f"store server {i} did not start")
                time.sleep(0.05)
        self._nats[i] = proc

    def _nats_down(self, i: int) -> None:
        proc = self._nats[i]
        if proc and proc.poll() is None:
            proc.kill()
            proc.wait()
        self._nats[i] = None

    def _need_core_pair(self, capability: str) -> None:
        # Named for the capability asked for, as every other missing capability is.
        if not getattr(self, "_core_pair", False):
            raise Unsupported(f"{capability} (needs the core failover pair: the 4.3 cases "
                              "start it with core_pair=True)")

    def _core(self, core: str) -> _Channel:
        if not getattr(self, "_core_pair", False) and not self._nats:
            raise Unsupported("core failover pair (the 4.3 cases start it with core_pair=True)")
        if core not in self.CORES:
            raise ServiceError(f"no core {core!r} (cores: {', '.join(self.CORES)})")
        if core in self._core_dead:
            raise ServiceError(f"{core} is down")
        return self.services[self.CORES[core][0]]

    def _core_role(self, core: str) -> str | None:
        if core in self._core_dead:
            return "off"
        return self._core(core).call("failover_status")["role"]

    def _serving_core(self) -> str | None:
        roles = {c: self._core_role(c) for c in self.CORES if c not in self._core_dead}
        for want in ("ACTIVE", "SERVING", "HANDING_OVER"):
            for c, r in roles.items():
                if r == want:
                    return c
        return None

    def _refresh_acked(self) -> None:
        for c in self.CORES:
            if c not in self._core_dead:
                # Kept across a restart: what a core acknowledged before it went down still
                # counts (TC-4.3-08 restores the core that went down).
                before = self._core_acked.get(c, [])
                now = self._core(c).call("core_acked")["ids"]
                self._core_acked[c] = before + [i for i in now if i not in set(before)]

    @property
    def active_core(self) -> str:
        self._need_core_pair("active core query")
        core = self._serving_core()
        if core is None:
            raise ServiceError("no core is serving")
        return core

    def core_outage(self, core: str | None = None) -> None:
        """The whole site goes dark: the core and its state-store server, at once."""
        self._need_core_pair("core outage")
        core = core or self.active_core
        self._refresh_acked()            # what it acknowledged before it went
        ch, site = self.CORES[core]
        self.services[ch].proc.kill()
        self.services[ch].proc.wait()
        self._core_dead.add(core)
        self._nats_down(site)

    def core_restore(self, core: str) -> None:
        """CORE-5: the site that went dark comes back: its store server, then its core, which
        stands by (the other core keeps the lease) and copies the store until it is complete.
        Returns once the core stands by; its resync is logged as `core_resynced`."""
        self._need_core_pair("core restore")
        if core not in self.CORES:
            raise ServiceError(f"no core {core!r} (cores: {', '.join(self.CORES)})")
        if core not in self._core_dead:
            raise ServiceError(f"{core} is not down")
        ch, site = self.CORES[core]
        self._nats_up(site)
        self.services[ch].close()
        self._start(ch, binary="nexus-core")
        self._core_dead.discard(core)
        self._failover_start(core)
        deadline = time.monotonic() + 30.0
        while not (self._core_role(core) == "STANDBY"
                   and self._core(core).call("failover_status")["ready"]):
            if time.monotonic() > deadline:
                raise ServiceError(f"{core} did not stand by after restore")
            time.sleep(0.05)
        # Wait for its resync, as the serving core sees it (its "ready for failback"
        # indication), up to 30 s; if it never comes, the failback is refused.
        while True:
            serving = self._serving_core()
            if serving and serving != core and \
                    self._core(serving).call("core_resynced")["peer_resynced"]:
                break
            if time.monotonic() > deadline:
                break
            time.sleep(0.05)
        self._pull_events()

    def core_failback(self, principal: str = "sup.okafor",
                      role: str = "ATC_SHIFT_SUPERVISOR") -> bool:
        """CORE-5: the operator's controlled failback, asked of the serving core. True if it
        was accepted; refused (and audited) until the primary has resynced."""
        self._need_core_pair("core failback")
        core = self._serving_core()
        if core is None:
            return False
        r = self._core(core).call("core_failback", principal=principal, role=role)
        self._pull_events()
        return bool(r["accepted"])

    def fail_core_node(self, core: str | None = None) -> None:
        """Stops one of the store's three consensus servers (the third site's)."""
        self._need_core_pair("consensus node stop")
        self._nats_down(2)

    def restore_core_node(self, core: str | None = None) -> None:
        self._need_core_pair("consensus node start")
        self._nats_up(2)

    def remove_raft_members(self, names: list[str]) -> None:
        self._need_core_pair("Raft membership control")
        for n in names:
            if n not in self.RAFT_MEMBERS:
                raise ServiceError(f"no store member {n!r} ({', '.join(self.RAFT_MEMBERS)})")
            self._nats_down(self.RAFT_MEMBERS[n])

    def core_write(self, n: int = 1) -> int:
        """Writes n records through the serving core; returns how many it acknowledged."""
        self._need_core_pair("acknowledged write API")
        core = self._serving_core()
        if core is None:
            return 0
        acked = int(self._core(core).call("core_write", n=n, wait_ms=2500)["acked"])
        self._pull_events()
        return acked

    def lost_acknowledged_writes(self) -> int:
        self._need_core_pair("write reconciliation")
        self._refresh_acked()
        acked = {i for ids in self._core_acked.values() for i in ids}
        core = self._serving_core()
        if core is None:
            raise ServiceError("no core is serving to read the store")
        stored = set(self._core(core).call("core_stored")["ids"])
        return len(acked - stored)

    def sessions_on(self) -> str:
        self._need_core_pair("session location")
        core = self._serving_core()
        if core and self._core(core).call("session_valid", token=self.SESSION)["valid"]:
            return core
        raise ServiceError("no serving core knows the operator's session (re-login needed)")

    # ---- CORE-4: predictive failover and "Fail over now" ---------------------------------
    def inject_predicted_score(self, score: float) -> None:
        """The active core's predicted failure score; it acts only at its 10 s evaluations."""
        self._need_core_pair("predictor score injection")
        self._core(self.active_core).call("predicted_score", score=score)

    def raise_core_metric(self, core: str | None, metric: str, value: float) -> None:
        self._need_core_pair("core metric injection")
        self._core(core or self.active_core).call("core_metric", metric=metric, value=value)

    def operator_failover(self, principal: str = "sup.okafor") -> None:
        """The single-action "Fail over now" control on the Caution alert (FR-4.2)."""
        self._need_core_pair("'Fail over now' control")
        self._core(self.active_core).call("fail_over_now", principal=principal)

    def core_console_port(self, core: str) -> int:
        """C-7: the port of the console a core serves (start the pair with core_env=console_env)."""
        self._need_core_pair("core console")
        ch = self._core(core)
        if "failover_console" not in self.capabilities(self.CORES[core][0]):
            raise Unsupported(f"failover_console on {core}")
        port = ch.call("failover_console")["port"]
        if port is None:
            raise Unsupported("core console (start the core pair with core_env=console_env)")
        return int(port)

    def audit_log(self) -> list[dict[str, Any]]:
        """The cores' failover decisions (security.audit.v1); other audit records are WORM-1."""
        self._need_core_pair("WORM log export")
        self._pull_events()
        return list(self._core_audit)

    def _pull_core_events(self) -> None:
        if not getattr(self, "_core_pair", False):
            return
        batch = []
        for c in self.CORES:
            if c in self._core_dead:
                continue
            for ev in self._core(c).call("core_events")["events"]:
                batch.append((int(ev["t_ms"]), c, ev))
        batch.sort(key=lambda b: b[0])
        for t_ms, c, ev in batch:
            if ev["kind"] == "audit":
                self._core_audit.append(ev["payload"])
            data = {k: v for k, v in ev.items() if k not in ("kind", "t_ms", "source")}
            self.log.emit(t_ms, c, ev["kind"], **data)

    def first_status(self, status: str, after: int):
        self._pull_events()
        return super().first_status(status, after)

    # ---- edge cluster: answered only once the edge service reports the capability --------
    # N-7: the primary is the host the site's virtual IP points at; the standby is the other.
    @property
    def primary(self) -> str:
        return self.vip_owner

    @property
    def standby(self) -> str:
        return NODE_B if self.vip_owner == NODE_A else NODE_A

    @property
    def vip_owner(self) -> str:
        if not self._paired:
            raise Unsupported("cluster_roles on nexus-edge (the N+1 pair starts with cluster=True)")
        owner = self._vip_file_owner()
        if owner is None:
            raise ServiceError("no host holds the site's virtual IP")
        return owner

    def role(self, node: str) -> str:
        if node in self._dead:
            return "off"
        return self._status_of(node)["role"]

    def _status_of(self, node: str) -> dict:
        return self._node(node).call("cluster_status")

    def cluster_status(self, node: str) -> dict:
        return self._status_of(node)

    def last_heartbeat_ms(self) -> int:
        """When the standby last received a good heartbeat (its clock, shared with the primary's)."""
        t = self._status_of(self.standby)["last_heartbeat_ms"]
        if t is None:
            raise ServiceError("the standby has not heard a heartbeat")
        return int(t)

    def suppress_heartbeats(self, node: str) -> None:
        self._node(node).call("suppress_heartbeats", on=True)

    def resume_heartbeats(self, node: str) -> None:
        if node in self._dead:
            return  # the fault is gone, but the host is off: nothing to resume
        self._node(node).call("suppress_heartbeats", on=False)

    def drop_heartbeats(self, node: str, n: int) -> None:
        self._node(node).call("drop_heartbeats", n=int(n))

    def delay_heartbeat(self, node: str, ms: int) -> None:
        """The next heartbeat from `node` goes `ms` late (jitter; up to 1 s)."""
        self._node(node).call("delay_heartbeat", ms=int(ms))

    def fail_attestation(self, node: str) -> None:
        # A hardware fault: it stays with the host across a power cycle until cleared.
        self._attest_fault[node] = True
        self._node(node).call("fail_attestation")

    def restore_attestation(self, node: str) -> None:
        self._attest_fault[node] = False
        if node not in self._dead:
            self._node(node).call("restore_attestation")

    def degrade(self, node: str) -> None:
        self._node(node).call("degrade")

    # ---- HZ-5: each host's own key store (SoftHSM2), removed and put back ------------------
    def _own_key_stores(self) -> None:
        """A throwaway SoftHSM2 token per host, so one host's key store can be pulled without
        touching the other's (or the shared CI token). Fresh random PINs, never printed."""
        util = shutil.which("softhsm2-util")
        if not util or not self._ks_env.get("NAD_PKCS11_MODULE"):
            raise Unsupported("own key stores need softhsm2-util and the key store settings")
        self._hsm_dir = tempfile.mkdtemp(prefix="nad-hz5-hsm-")
        label = f"nad-hz5-{secrets.token_hex(4)}"
        pin = secrets.token_hex(16)
        for node in (NODE_A, NODE_B):
            base = os.path.join(self._hsm_dir, node)
            os.makedirs(os.path.join(base, "tokens"))
            os.makedirs(os.path.join(base, "pulled"))
            conf = os.path.join(base, "softhsm2.conf")
            with open(conf, "w") as fh:
                fh.write(f"directories.tokendir = {base}/tokens\nobjectstore.backend = file\nlog.level = ERROR\n")
            self._host_env[CHANNEL[node]] = {"SOFTHSM2_CONF": conf, "NAD_TOKEN_LABEL": label,
                                             "SOFTHSM_USER_PIN": pin}
        made = subprocess.run([util, "--init-token", "--free", "--label", label, "--so-pin", secrets.token_hex(16),
                               "--pin", pin], env={"PATH": os.environ.get("PATH", ""),
                                                   "SOFTHSM2_CONF": self._host_env[CHANNEL[NODE_A]]["SOFTHSM2_CONF"]},
                              capture_output=True, text=True)
        if made.returncode != 0:
            # Not CalledProcessError: its message would carry the command line, PINs and all.
            raise ServiceError(f"softhsm2-util could not make the host's token: {made.stderr.strip()}")

    def _token_dir(self, node: str, where: str = "tokens") -> str:
        assert self._hsm_dir, "start the target with own_key_stores=True"
        return os.path.join(self._hsm_dir, node, where)

    def remove_key_store(self, node: str) -> None:
        """The host's key store is pulled out: its token leaves the library's token directory
        while the host runs (staging: a technician removes the HSM)."""
        self._node_any(node)
        for name in os.listdir(self._token_dir(node)):
            os.rename(os.path.join(self._token_dir(node), name), os.path.join(self._token_dir(node, "pulled"), name))

    def restore_key_store(self, node: str) -> None:
        """The same key store is put back."""
        self._node_any(node)
        for name in os.listdir(self._token_dir(node, "pulled")):
            os.rename(os.path.join(self._token_dir(node, "pulled"), name), os.path.join(self._token_dir(node), name))

    def key_store_pin(self, node: str) -> str:
        """The throwaway PIN of the host's own key store, for leak checks only (never print it)."""
        return self._host_env[CHANNEL[node]]["SOFTHSM_USER_PIN"]

    def trust_status(self, node: str) -> dict:
        return self._node(node).call("trust_status")

    def service_stderr(self, node: str) -> str:
        """What a host's process wrote to standard error so far (stopped hosts: all of it)."""
        ch = self.services[CHANNEL[node]]
        if ch.proc.poll() is None or not ch.proc.stderr:
            return ""
        return ch.proc.stderr.read() or ""

    # ---- N-8: fencing and controlled return --------------------------------------------
    def fenced(self, node: str) -> bool:
        self._node_any(node)
        return bool(self._bmc and self._bmc.fenced(node))

    def bmc_fault(self, fault: str | None) -> None:
        """Fault: the BMC is "silent" or "refuses" (a failed primary that cannot be fenced)."""
        self._node_any(NODE_A)
        assert self._bmc is not None and fault in (None, "silent", "refuses")
        self._bmc.fault = fault

    def bmc_requests(self) -> list[dict]:
        return list(self._bmc.requests) if self._bmc else []

    def _node_any(self, node: str) -> None:
        if not self._paired:
            raise Unsupported("cluster_roles on nexus-edge (start the target with cluster=True)")
        if node not in CHANNEL:
            raise ServiceError(f"no edge host {node!r}")

    def _boot(self, node: str, role: str) -> _Channel:
        """Starts the host's process again (power on, or its services restarting)."""
        self._node_any(node)
        if node not in self._dead:
            raise ServiceError(f"{node} is still running")
        self.services[CHANNEL[node]].close()
        self._start(CHANNEL[node], binary="nexus-edge")
        self._dead.discard(node)
        peer = NODE_B if node == NODE_A else NODE_A
        ch = self.services[CHANNEL[node]]
        ch.call("cluster_start", node=node, peer=peer, role=role, hb_port=self._hb_ports[node],
                peer_hb_port=self._hb_ports[peer], attestation_fault=self._attest_fault.get(node, False),
                **self._common)
        return ch

    def restart_services(self, node: str) -> bool:
        """The failed host's services come back on their own, as the primary they last were.
        Returns whether it got the virtual IP back (it must not)."""
        self._boot(node, "primary")
        self.wait(50)
        return self.vip_owner == node

    def readmit(self, node: str, by: str = "site.engineer") -> bool:
        """A person re-admits a fenced host: it boots as a candidate, must pass attestation,
        then the person clears the fence and the primary takes it as standby. Never primary."""
        self._node_any(node)
        if node in self._dead:
            try:
                ch = self._boot(node, "candidate")
            except ServiceError:
                # HZ-5: it could not even start its part (no key store): it stays out, fenced.
                self._pull_events()
                return False
        else:
            ch = self._node(node)
        if not ch.call("readmit_check", by=by)["ok"]:
            self._pull_events()
            return False
        assert self._bmc is not None
        self._bmc.unfence(node)                      # the person, at the BMC console
        primary = self.vip_owner
        rep_port = _free_port(socket.SOCK_STREAM)
        self._node(primary).call("accept_standby", peer=node, rep_port=rep_port, by=by)
        ch.call("join_as_standby", peer=primary, rep_port=rep_port, by=by)
        deadline = time.monotonic() + 3.0
        while True:
            st = ch.call("cluster_status")
            if st["last_heartbeat_ms"] is not None and st["rep_connected"] and st["rep_applied"] > 0:
                break
            if time.monotonic() > deadline:
                raise ServiceError(f"{node} did not join as standby: {st}")
            time.sleep(0.01)
        self._pull_events()
        return True

    def last_heartbeat_wire(self, node: str) -> bytes:
        """The last heartbeat datagram `node` sent, as it went on the wire (for replay tests)."""
        return bytes.fromhex(self._node(node).call("last_heartbeat_wire")["hex"])

    def heartbeat_port(self, node: str) -> int:
        """The UDP port `node` listens for heartbeats on (127.0.0.1), for forged-packet tests."""
        self._node(node)
        return self._hb_ports[node]

    def track_state_of(self, node: str) -> list[dict]:
        """Every track's filter state on one host, exactly as held (N-7 continuity checks)."""
        return self._node(node).call("track_state")["tracks"]

    def ingest_at(self, node: str, seed: int, count: int, t_s: float) -> dict:
        """Scenario traffic sent to one host directly, whatever the virtual IP says."""
        self._fed = True
        return self._node(node).call("ingest_scenario", seed=seed, count=count, t_s=t_s)

    def power_off(self, node: str) -> None:
        """Hard power loss: the host's process is killed outright, mid-whatever (4.2, TC-4.2-04)."""
        ch = self._node(node)
        if len(self._alive()) == 1 and not self.neighbours_up:
            raise Unsupported("losing both edge hosts: the services target has no neighbor site (DD-04, 4.5)")
        self._pull_events()
        ch.proc.kill()
        ch.proc.wait()
        self._dead.add(node)

    @property
    def edge_status(self) -> str:
        return self._need("nexus-edge", "edge_status").call("edge_status")["status"]

    # ---- sensor input (N-1): ASTERIX blocks into the edge's ingest ----------------------
    def ingest_scenario(self, seed: int = 1, count: int = 20, t_s: float = 0.0) -> dict:
        """Feeds the simulator's seeded radar and ADS-B traffic (synthetic, SIM flag set)."""
        self._fed = True
        return self._need("nexus-edge", "sensor_ingest").call("ingest_scenario", seed=seed, count=count, t_s=t_s)

    def ingest_spoof(self, *, seed: int, count: int, index: int, t_s: float,
                     d_east: float = 0.0, d_north: float = 0.0) -> dict:
        """N-3: aircraft `index`'s ADS-B shifted by (d_east, d_north) NM: a spoofer (synthetic)."""
        self._fed = True
        return self._need("nexus-edge", "sensor_ingest").call(
            "ingest_spoof", seed=seed, count=count, index=index, t_s=t_s,
            d_east=d_east, d_north=d_north)

    def ingest_hex(self, hex_block: str) -> dict:
        self._fed = True
        return self._need("nexus-edge", "sensor_ingest").call("ingest_hex", hex=hex_block)

    def ingest_counts(self, sac: int, sic: int) -> dict:
        return self._need("nexus-edge", "sensor_ingest").call("ingest_counts", sac=sac, sic=sic)

    # ---- tracking (N-2) -----------------------------------------------------------------
    def _need_traffic(self) -> None:
        if not self._fed:
            raise Unsupported("baseline traffic (the services target carries none until fed; "
                              "the 5,000-track replay is N-9)")

    @property
    def tracks(self) -> int:
        self._need_traffic()
        return int(self._need("nexus-edge", "tracking").call("tracks")["count"])

    def track_ids(self) -> set[str]:
        self._need_traffic()
        return {str(i) for i in self._need("nexus-edge", "tracking").call("tracks")["ids"]}

    def track_info(self) -> dict:
        return self._need("nexus-edge", "tracking").call("tracks")

    def track_telemetry(self, track_id: int) -> dict:
        """One track as telemetry.track.v2, unsigned, for inspection (signature_hmac is null)."""
        return self._need("nexus-edge", "tracking").call("track_telemetry", id=track_id)

    # ---- N-4: signed, encrypted track messages to the core -------------------------------
    def link_keys(self, key_id: str, generate: bool = False) -> dict:
        """The edge finds (or, in CI, makes) its track-message keys; the core trusts them."""
        if not self._ks_env:
            raise Unsupported("key store (start the target with keystore=True)")
        edge = self._need("nexus-edge", "track_link").call("link_keys", key_id=key_id,
                                                              generate=generate)
        self._need("nexus-core", "track_link").call("trust_edge", **edge)
        return edge

    # ---- N-5: encrypted ring buffer while isolated --------------------------------------
    def buffer_start(self, generate: bool = False) -> dict:
        """Starts the edge's buffer (needs `link_keys` and NAD_BUFFER_DIR in edge_env)."""
        return self._need("nexus-edge", "track_buffer").call("buffer_start", generate=generate)

    def buffer_status(self) -> dict:
        return self._need("nexus-edge", "track_buffer").call("buffer_status")

    # ---- N-6: chronological replay on rejoin (the harness carries it, as the bus will) -----
    def replay_batch(self, max_records: int = 100) -> dict:
        r = self._need("nexus-edge", "track_buffer").call("replay_batch", max=max_records)
        self._pull_events()
        return r

    def replay_ack(self, through: int) -> dict:
        r = self._need("nexus-edge", "track_buffer").call("replay_ack", through=through)
        self._pull_events()
        return r

    def replay_to_core(self, max_records: int = 100, batches: int = 1_000) -> list[dict]:
        """Replays everything pending: each envelope to the core, then the core's answers
        confirmed back to the edge. Returns the core's answer for every record sent."""
        answers: list[dict] = []
        for _ in range(batches):
            b = self.replay_batch(max_records)
            if not b["ready"] or not b["envelopes"]:
                break
            for e in b["envelopes"]:
                answers.append({"seq": e["seq"], **self.core_receive(e["envelope"])})
            self.replay_ack(b["envelopes"][-1]["seq"])
        return answers

    def seal_track(self, track_id: int) -> dict:
        """The edge's message for one track: {"subject", "envelope"} as it would go on the bus."""
        return self._need("nexus-edge", "track_link").call("seal_track", id=track_id)

    def core_receive(self, envelope: str | dict) -> dict:
        """The core opens one envelope: {"accepted": True, "track"} or {"refusal", "audit"}."""
        return self._need("nexus-core", "track_link").call("receive_track", envelope=envelope)

    def core_track_counts(self) -> dict:
        return self._need("nexus-core", "track_link").call("track_link_counts")

    # ---- backhaul faults (E-4): a test link inside the edge service ----------------------
    # On staging the same tests drive the real interface (nexus_harness.faults); here the
    # fault is applied to the link the edge's monitor reads, so its real decision logic runs.
    def cut_backhaul(self) -> None:
        self._need("nexus-edge", "backhaul_faults").call("cut_backhaul")

    def restore_backhaul(self) -> None:
        self._need("nexus-edge", "backhaul_faults").call("restore_backhaul")

    def set_loss(self, pct: float) -> None:
        self._need("nexus-edge", "backhaul_faults").call("set_loss", pct=float(pct))

    def set_latency(self, ms: int) -> None:
        self._need("nexus-edge", "backhaul_faults").call("set_latency", ms=float(ms))

    # ---- edge clock (HZ-1, TC-G-03): checked against the core's time ----------------------
    # The services edge runs no PTP/NTP daemon: its reference is the core's time, so there is
    # nothing to stop here. On staging `stop_time_sync` stops ptp4l/phc2sys/chronyd.
    def stop_time_sync(self) -> None:
        self._need("nexus-edge", "clock_watch")

    def drift_clock(self, ms: int) -> None:
        """Steps the edge's wall clock by `ms` (either way), as `date -s` does on staging."""
        self._need("nexus-edge", "clock_watch").call("clock_step", ms=int(ms))
        self._pull_events()

    def clock_status(self) -> dict:
        return self._need("nexus-edge", "clock_watch").call("clock_status")

    def hold_core_time(self, held: bool = True) -> None:
        """The core's time messages stop reaching the edge (the clock source goes silent)."""
        self._need("nexus-edge", "clock_watch").call("core_time_hold", held=held)

    # ---- edge sessions (A-3): sign-in, session mode and control at the edge --------------
    # The harness signs in through a throwaway stand-in for the core's token key, built into
    # harness builds only. The edge checks every token exactly as it checks a real core's.
    def edge_login(self, principal: str, local: bool = True, **identity: Any) -> str:
        """A-11: `role="engineer"` and `site="EDGE-US-SE-02"` (or `site=None`, a card naming no
        site) change what the test core signs in; by default an operator at the edge's own site."""
        unknown = set(identity) - {"role", "site"}
        if unknown:
            raise TypeError(f"edge_login: unknown {sorted(unknown)}")
        r = self._need("nexus-edge", "edge_sessions").call("edge_login", principal=principal, local=local,
                                                            **identity)
        self._pull_events()
        return r["decision"]

    def edge_session_mode(self, principal: str) -> str | None:
        return self._need("nexus-edge", "edge_sessions").call("edge_session_mode", principal=principal)["mode"]

    def edge_control(self, principal: str, action: str = "TRACK_OVERRIDE") -> str:
        r = self._need("nexus-edge", "edge_sessions").call("edge_control", principal=principal, action=action)
        self._pull_events()
        return r["decision"]

    # ---- security log (A-9): every audit event, hash-chained, walked end to end ------------
    def security_log(self) -> dict[str, Any]:
        """Walks the edge's whole security log: records, checkpoints, and any break found."""
        return self._need("nexus-edge", "security_log").call("security_log")

    # ---- display feed (A-4): frames to the console, independent of access control ---------
    # ---- C-2: the console, served from the edge over mTLS ---------------------------------
    @staticmethod
    def console_env(pki: Any) -> dict[str, str]:
        """Edge settings that serve the built console from the node (pass as edge_env)."""
        dist = REPO_ROOT / "console" / "dist"
        if not (dist / "app.js").is_file():
            raise Unsupported(f"built console in {dist} (cd console && npm ci && npm run build)")
        return {
            "NAD_CONSOLE_LISTEN": "127.0.0.1:0",
            "NAD_CONSOLE_CA": str(pki.cert("ca")),
            "NAD_CONSOLE_CRL": str(pki.crl),
            "NAD_CONSOLE_CERT": str(pki.node_cert),
            "NAD_CONSOLE_KEY": str(pki.node_key),
            "NAD_CONSOLE_DIR": str(dist),
            # C-6: the console's card reader stand-in holds this run's throwaway test cards.
            "NAD_CONSOLE_CARD_READER": str(pki.directory),
        }

    def console_port(self) -> int:
        port = self._need("nexus-edge", "console").call("console")["port"]
        if port is None:
            raise Unsupported("console (start the edge with console_env)")
        return int(port)

    def console_cosign_minutes(self, minutes: int) -> None:
        """C-6: a shorter console co-sign grant (1..15 min), so a test can watch it expire."""
        self._need("nexus-edge", "console_cosign").call("console_cosign_minutes", minutes=int(minutes))

    # ---- N-10: health messages ------------------------------------------------------------
    def health_sent(self) -> list[dict]:
        """system.health.v2 messages that reached the core since the last call, oldest first."""
        return self._need("nexus-edge", "health_report").call("health_sent")["messages"]

    def health_outbox(self) -> dict:
        return self._need("nexus-edge", "health_report").call("health_outbox")

    def core_audit_log(self) -> list[dict]:
        """The core's audit entries (kept in memory until it has its own security log)."""
        return self.services["nexus-core"].call("audit_log")["entries"]

    def core_health_predictions(self) -> dict:
        """PM-6: the core's model (name, version, digest) and every gate evaluation it logged."""
        return self.services["nexus-core"].call("health_predictions")

    def core_receive_health(self, message: dict | str, know: str | None = None) -> dict:
        ch = self._need("nexus-core", "health_receive")
        if know:
            ch.call("know_node", node_id=know)
        return ch.call("receive_health", message=message)

    # ---- R-3: aerodrome data at the edge --------------------------------------------------
    def aero_key(self, public_key_sec1: bytes) -> None:
        """Gives the edge the import public key (in the field: part of its configuration)."""
        self._need("nexus-edge", "aero_reference").call("aero_key", public_key=public_key_sec1.hex())

    def aero_push(self, wire: bytes) -> dict:
        """A signed bundle as it arrives from the core on the security link."""
        return self._need("nexus-edge", "aero_reference").call("aero_push", wire=wire.decode())

    # ---- N-9: capacity (TC-S-01, TC-S-04, TC-S-05) ------------------------------------------

    def load_start(self, count: int, hz: float = 10.0, seed: int = 21, t0_s: float = 0.0) -> dict:
        """Starts a full-rate simulated sensor feed of `count` aircraft inside the edge."""
        return self._need("nexus-edge", "capacity_feed").call(
            "load_start", count=int(count), hz=float(hz), seed=int(seed), t0_s=float(t0_s))

    def load_stop(self) -> dict:
        """Stops the feed; what the edge did with it (latency, rates, drops, overload)."""
        return self._need("nexus-edge", "capacity_feed").call("load_stop")

    def aero_status(self) -> dict | None:
        return self._need("nexus-edge", "aero_reference").call("aero_status")

    def display_rate_hz(self, from_ms: int, to_ms: int) -> float:
        """Console frames per second the edge sent between two service-clock times."""
        n = self._need("nexus-edge", "display_feed").call("display_frames", from_ms=int(from_ms), to_ms=int(to_ms))["frames"]
        return n * 1000.0 / max(1, to_ms - from_ms)

    # ---- two-person co-sign and the core's revocation lists (A-5c, TC-G-01) ----------------
    # The harness plays the core (CA root, revocation lists) and the console's card readers:
    # it signs with the throwaway test cards, and the edge runs its real checks on them.
    def core_trust_update(self, ca_der: bytes, crl_der: bytes) -> None:
        self._need("nexus-edge", "cosign").call("core_trust_update", ca_der=ca_der.hex(), crl_der=crl_der.hex())

    def cosign_challenge(self) -> bytes:
        return bytes.fromhex(self._need("nexus-edge", "cosign").call("cosign_challenge")["challenge"])

    def cosign_message(self, challenge: bytes, operator_cert: bytes, supervisor_cert: bytes,
                       minutes: int = 15) -> bytes:
        r = self._need("nexus-edge", "cosign").call(
            "cosign_message", challenge=challenge.hex(), operator_cert=operator_cert.hex(),
            supervisor_cert=supervisor_cert.hex(), minutes=int(minutes))
        return bytes.fromhex(r["message"])

    def grant_control(self, principal: str, challenge: bytes, operator_cert: bytes,
                      operator_sig: bytes | None, supervisor_cert: bytes | None,
                      supervisor_sig: bytes | None, minutes: int = 15,
                      operator_on_site: bool = True, supervisor_on_site: bool = True) -> tuple[str, list[str]]:
        """One co-sign attempt. Returns (decision, threat indicators)."""
        hx = lambda b: None if b is None else b.hex()  # noqa: E731
        r = self._need("nexus-edge", "cosign").call(
            "grant_control", principal=principal, challenge=challenge.hex(), minutes=int(minutes),
            operator_cert=operator_cert.hex(), operator_sig=hx(operator_sig),
            supervisor_cert=hx(supervisor_cert), supervisor_sig=hx(supervisor_sig),
            operator_on_site=operator_on_site, supervisor_on_site=supervisor_on_site)
        self._pull_events()
        return r["decision"], list(r["indicators"])

    # ---- HZ-3 (#381, TC-G-16): an insider with valid credentials ----------------------------
    def edge_control_detail(self, principal: str, action: str = "TRACK_OVERRIDE") -> tuple[str, list[str]]:
        """A control action; returns (decision, threat indicators) from its audit record."""
        r = self._need("nexus-edge", "insider_watch").call("edge_control", principal=principal, action=action)
        self._pull_events()
        return r["decision"], list(r["indicators"])

    def insider_thresholds(self) -> dict[str, Any]:
        """The thresholds in force: Q5's, or the signed configuration's (change control)."""
        return self._need("nexus-edge", "insider_watch").call("insider_thresholds")

    def config_cosign_message(self, challenge: bytes, requester_cert: bytes, cosigner_cert: bytes,
                              config_digest: str) -> bytes:
        r = self._need("nexus-edge", "insider_watch").call(
            "config_cosign_message", challenge=challenge.hex(), requester_cert=requester_cert.hex(),
            cosigner_cert=cosigner_cert.hex(), config_digest=config_digest)
        return bytes.fromhex(r["message"])

    def config_push(self, principal: str, challenge: bytes, config_digest: str, requester_cert: bytes,
                    requester_sig: bytes | None, cosigner_cert: bytes | None,
                    cosigner_sig: bytes | None) -> tuple[str, list[str]]:
        """One configuration push with the cards' signatures. Returns (decision, indicators)."""
        hx = lambda b: None if b is None else b.hex()  # noqa: E731
        r = self._need("nexus-edge", "insider_watch").call(
            "config_push", principal=principal, challenge=challenge.hex(), config_digest=config_digest,
            requester_cert=requester_cert.hex(), requester_sig=hx(requester_sig),
            cosigner_cert=hx(cosigner_cert), cosigner_sig=hx(cosigner_sig))
        self._pull_events()
        return r["decision"], list(r["indicators"])

    def core_revoke(self, principal: str, serial: str = "") -> bool:
        """Revokes at the core. Returns whether the edge could be sent the new list now."""
        r = self._need("nexus-edge", "core_revocations").call("core_revoke", principal=principal, serial=serial)
        self._pull_events()
        return bool(r["sent"])

    def core_hold_revocations(self, hold: bool = True) -> None:
        self._need("nexus-edge", "core_revocations").call("core_hold_revocations", hold=hold)

    def core_push_revocations(self, signed_before_cut: bool = False) -> dict[str, Any]:
        r = self._need("nexus-edge", "core_revocations").call(
            "core_push_revocations", signed_before_cut=signed_before_cut)
        self._pull_events()
        return r

    def may_replay(self) -> bool:
        return bool(self._need("nexus-edge", "core_revocations").call("may_replay")["may_replay"])

    # ---- breach containment (A-10): the three triggers and what containment leaves ---------
    def run_binary(self, host: str, contents: bytes, principal: str | None = None) -> dict[str, Any]:
        r = self._need("nexus-edge", "containment").call(
            "run_binary", host=host, contents=contents.hex(), principal=principal)
        self._pull_events()
        return r

    def present_cert(self, host: str, cert_der: bytes, port: int | None = None,
                     principal: str | None = None) -> dict[str, Any]:
        r = self._need("nexus-edge", "containment").call(
            "present_cert", host=host, cert_der=cert_der.hex(), port=port, principal=principal)
        self._pull_events()
        return r

    def verify_request(self, host: str, principal: str, expired: bool = False) -> dict[str, Any]:
        r = self._need("nexus-edge", "containment").call(
            "verify_request", host=host, principal=principal, expired=expired)
        self._pull_events()
        return r

    def probe(self, src: str, dst: str, port: int | None = None) -> bool:
        return bool(self._need("nexus-edge", "containment").call("probe", **{"from": src, "to": dst, "port": port})["reachable"])

    def snapshot(self, host: str) -> dict[str, Any]:
        return self._need("nexus-edge", "containment").call("snapshot", host=host)

    def pause_link_probe(self, paused: bool = True) -> None:
        """Failure case 1: the link monitor's own probe stops reporting."""
        self._need("nexus-edge", "backhaul_faults").call("pause_link_probe", paused=paused)
