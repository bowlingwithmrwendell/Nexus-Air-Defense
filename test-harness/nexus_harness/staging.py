"""`Target` implementation for the air-gapped staging environment.

Faults run as shell commands over SSH (the same commands printed on the manual run sheets).
State comes from the site's event stream: system.health.v1 and security.audit.v1 records as
JSON lines. Time is the real clock; the plan's entry criteria require clock skew under 1 ms,
which is what lets event timestamps be compared with the harness's T0 marks.
"""
from __future__ import annotations

import json
import os
import shlex
import subprocess
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Protocol

import yaml

from . import faults
from .events import EventLog
from .target import Target, Unsupported


class Runner(Protocol):
    def run(self, host: str, command: str) -> tuple[int, str]: ...


@dataclass
class SshRunner:
    user: str
    identity_file: str | None = None
    connect_timeout_s: int = 5

    def run(self, host: str, command: str) -> tuple[int, str]:
        argv = ["ssh", "-o", "BatchMode=yes", "-o", f"ConnectTimeout={self.connect_timeout_s}"]
        if self.identity_file:
            argv += ["-i", self.identity_file]
        if host in ("localhost", "local"):
            proc = subprocess.run(command, shell=True, capture_output=True, text=True)
        else:
            proc = subprocess.run(argv + [f"{self.user}@{host}", command], capture_output=True, text=True)
        return proc.returncode, proc.stdout + proc.stderr


def _parse_ts(ts: str) -> float:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


class StagingTarget(Target):
    kind = "staging"

    def __init__(self, site: dict[str, Any], runner: Runner | None = None,
                 clock=time.time, sleep=time.sleep) -> None:
        self.site = site
        ssh = site.get("ssh", {})
        self.runner = runner or SshRunner(ssh.get("user", "nexus-test"),
                                          os.environ.get(ssh.get("identity_file_env", ""), None),
                                          ssh.get("connect_timeout_s", 5))
        self._clock, self._sleep = clock, sleep
        self._t_start = clock()
        self.log = EventLog()
        self._lines_read = 0
        self._edge = site["edge"]
        self._owner = self._edge["primary"]["name"]
        self._status = "HEALTHY"
        self.commands: list[tuple[str, str]] = []     # every command sent, for the evidence file

    @classmethod
    def from_file(cls, path: str | Path, **kw: Any) -> "StagingTarget":
        return cls(yaml.safe_load(Path(path).read_text()), **kw)

    # ------------------------------------------------------------------ plumbing
    def _exec(self, host: str, command: str) -> str:
        self.commands.append((host, command))
        rc, out = self.runner.run(host, command)
        if rc != 0:
            raise RuntimeError(f"{host}: `{command}` exited {rc}: {out.strip()[:300]}")
        return out

    def _hook(self, name: str, host: str, **fmt: Any) -> str:
        template = self.site.get("hooks", {}).get(name)
        if not template:
            raise Unsupported(f"staging lacks the '{name}' hook (add it to the site config)")
        return self._exec(host, template.format(**fmt))

    def _node_cfg(self, name: str) -> dict[str, Any]:
        for cfg in self._edge.values():
            if cfg["name"] == name:
                return cfg
        raise KeyError(name)

    def poll_events(self) -> int:
        """Read new event lines from the collector and add them to the log."""
        ev = self.site["events"]
        out = self._exec(ev["host"], f"tail -n +{self._lines_read + 1} {shlex.quote(ev['path'])}")
        added = 0
        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            self._lines_read += 1
            rec = json.loads(line)
            t_ms = int((_parse_ts(rec["timestamp_utc"]) - self._t_start) * 1000)
            if "audit_id" in rec:
                self.log.emit(t_ms, "audit", "audit", decision=rec["decision"], action=rec["action"], payload=rec)
            elif "node_id" in rec and "status" in rec:
                self.log.emit(t_ms, rec["node_id"], "health", status=rec["status"], payload=rec)
                self.log.emit(t_ms, rec["node_id"], "status", status=rec["status"])
                if rec["status"] == "FAILOVER_ACTIVE":
                    self.log.emit(t_ms, rec["node_id"], "takeover", vip=rec["node_id"], cause="reported")
                    self._owner = rec["node_id"]
                if rec["node_id"] == self._owner:
                    self._status = rec["status"]
            else:
                self.log.emit(t_ms, rec.get("source", "site"), rec.get("kind", "event"), **rec)
            added += 1
        return added

    # ------------------------------------------------------------------ clock
    @property
    def now(self) -> int:
        return int((self._clock() - self._t_start) * 1000)

    def wait(self, ms: int, step: int = 10) -> None:
        end = self.now + ms
        poll_every = max(step, 50) / 1000
        while self.now < end:
            self._sleep(min(poll_every, (end - self.now) / 1000))
            self.poll_events()

    # ------------------------------------------------------------------ edge
    @property
    def primary(self) -> str: return self._owner
    @property
    def standby(self) -> str:
        names = [c["name"] for c in self._edge.values()]
        return next(n for n in names if n != self._owner)
    @property
    def vip_owner(self) -> str: return self._owner
    @property
    def edge_status(self) -> str: return self._status

    def _iface_host(self) -> tuple[str, str]:
        cfg = self._node_cfg(self._owner)
        return cfg["host"], cfg["backhaul_iface"]

    def cut_backhaul(self) -> None:
        host, iface = self._iface_host(); self._exec(host, faults.link_down(iface))
    def restore_backhaul(self) -> None:
        host, iface = self._iface_host(); self._exec(host, faults.link_up(iface))
    def set_loss(self, pct: float) -> None:
        host, iface = self._iface_host()
        self._exec(host, faults.netem_loss(iface, pct) if pct else faults.netem_clear(iface))
    def set_latency(self, ms: int) -> None:
        host, iface = self._iface_host(); self._exec(host, faults.netem_delay(iface, ms))
    def suppress_heartbeats(self, node: str) -> None:
        self._hook("suppress_heartbeats", self._node_cfg(node)["host"])
    def resume_heartbeats(self, node: str) -> None:
        self._hook("resume_heartbeats", self._node_cfg(node)["host"])
    def power_off(self, node: str) -> None:
        self._exec("localhost", faults.bmc_power_off(self._node_cfg(node)["bmc"]))
    # TC-G-03: the edge host's own time daemons, and its wall clock (whole seconds, date -s).
    def stop_time_sync(self) -> None:
        self._exec(self._node_cfg(self._owner)["host"], faults.stop_time_sync())
    def drift_clock(self, ms: int) -> None:
        if ms % 1000:
            raise Unsupported("sub-second clock step on staging (date -s takes whole seconds)")
        self._exec(self._node_cfg(self._owner)["host"], faults.drift_clock(ms // 1000))
    def fail_attestation(self, node: str) -> None:
        self._hook("fail_attestation", self._node_cfg(node)["host"])

    # ------------------------------------------------------------------ core
    def core_outage(self, core: str | None = None) -> None:
        core = core or next(iter(self.site["cores"]))
        self._hook("core_outage", self.site["cores"][core]["host"])
    def inject_predicted_score(self, score: float) -> None:
        core = next(iter(self.site["cores"].values()))
        self._hook("inject_predicted_score", core["host"], score=score)
    def _core_host(self, core: str | None) -> str:
        return self.site["cores"][core or next(iter(self.site["cores"]))]["host"]
    def fail_core_node(self, core: str | None = None) -> None:
        self._hook("fail_core_node", self._core_host(core))
    def restore_core_node(self, core: str | None = None) -> None:
        self._hook("restore_core_node", self._core_host(core))
    def set_commit_latency(self, core: str | None, ms: float) -> None:
        self._hook("set_commit_latency", self._core_host(core), ms=ms)
