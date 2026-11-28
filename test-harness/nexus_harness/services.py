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
import subprocess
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
                 edge_env: dict[str, str] | None = None, keystore: bool = False) -> None:
        if tracks is not None:
            raise Unsupported("track load injection")
        # N-4: only a test that asks gets the key store settings, passed explicitly to the edge
        # and the core (which share the one SoftHSM token in CI; ADR-008).
        self._ks_env: dict[str, str] = {}
        if keystore:
            missing = [k for k in KEYSTORE_ENV if not os.environ.get(k)]
            if missing:
                raise Unsupported(f"key store not configured for this run ({', '.join(missing)})")
            self._ks_env = {k: os.environ[k] for k in KEYSTORE_ENV}
        bin_dir = Path(bin_dir or os.environ.get("NEXUS_BIN_DIR") or REPO_ROOT / "target" / "debug")
        if not bin_dir.is_absolute():
            bin_dir = REPO_ROOT / bin_dir
        self.log = EventLog()
        self._bin_dir = bin_dir
        self._edge_env = dict(edge_env or {})
        self.services: dict[str, _Channel] = {}
        self.info: dict[str, dict[str, Any]] = {}
        # The simulator starts warmed up with baseline traffic; these services carry none until
        # a test feeds them. Track counts are a named skip until then, never a misleading 0.
        self._fed = False
        try:
            for name in SERVICES:
                self._start(name)
        except BaseException:
            self.close()
            raise

    def _start(self, name: str) -> None:
        env = {**self._ks_env, **(self._edge_env if name == "nexus-edge" else {})}
        ch = _Channel(self._bin_dir / name, env or None)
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
        return self.services[service]

    def close(self) -> None:
        for ch in self.services.values():
            ch.close()

    # ---- clock (real time, read from the edge service) -----------------------------------
    @property
    def now(self) -> int:
        return int(self._need("nexus-edge", "clock").call("now")["now_ms"])

    def wait(self, ms: int, step: int = 10) -> None:
        if ms > MAX_WAIT_MS:
            # Real time cannot be fast-forwarded: soak and 72 h buffer runs belong on staging.
            raise Unsupported(f"real-time wait of {int(ms)} ms (services limit {MAX_WAIT_MS} ms)")
        self._need("nexus-edge", "clock").call("wait", ms=int(ms))
        self._pull_events()

    # ---- events: status changes, health records and alerts raised inside the services ----
    def _pull_events(self) -> None:
        """Copies every event the edge raised since the last pull into `self.log`.

        Events carry the service's own time (`t_ms`, same clock as `now`), so a test measures
        when the service changed state, not when the harness happened to ask.
        """
        if "events" not in self.capabilities("nexus-edge"):
            return
        for ev in self.services["nexus-edge"].call("events")["events"]:
            data = {k: v for k, v in ev.items() if k not in ("kind", "t_ms")}
            self.log.emit(int(ev["t_ms"]), "nexus-edge", ev["kind"], **data)

    def first_status(self, status: str, after: int):
        self._pull_events()
        return super().first_status(status, after)

    # ---- edge cluster: answered only once the edge service reports the capability --------
    @property
    def primary(self) -> str:
        return self._need("nexus-edge", "cluster_roles").call("primary")["node"]

    @property
    def standby(self) -> str:
        return self._need("nexus-edge", "cluster_roles").call("standby")["node"]

    @property
    def vip_owner(self) -> str:
        return self._need("nexus-edge", "cluster_roles").call("vip_owner")["node"]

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

    # ---- edge sessions (A-3): sign-in, session mode and control at the edge --------------
    # The harness signs in through a throwaway stand-in for the core's token key, built into
    # harness builds only. The edge checks every token exactly as it checks a real core's.
    def edge_login(self, principal: str, local: bool = True) -> str:
        r = self._need("nexus-edge", "edge_sessions").call("edge_login", principal=principal, local=local)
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
        }

    def console_port(self) -> int:
        port = self._need("nexus-edge", "console").call("console")["port"]
        if port is None:
            raise Unsupported("console (start the edge with console_env)")
        return int(port)

    # ---- N-10: health messages ------------------------------------------------------------
    def health_sent(self) -> list[dict]:
        """system.health.v2 messages that reached the core since the last call, oldest first."""
        return self._need("nexus-edge", "health_report").call("health_sent")["messages"]

    def health_outbox(self) -> dict:
        return self._need("nexus-edge", "health_report").call("health_outbox")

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
