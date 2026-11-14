"""Reference simulator of the Nexus topology for Sections 4.1, 4.2, 4.3 and 3.4.

It runs on a virtual millisecond clock, so a 4-hour credential test takes milliseconds of
real time. It is a stand-in so the harness and the tests can be built and proven before
the air-gapped staging environment exists. It implements the blueprint behavior as
written; where the blueprint is silent the assumption is named in ASSUMPTIONS.

Telemetry is tracked as contiguous sequence-number ranges, not individual messages, so
5,000 tracks x 10 Hz (50,000 updates/s) for hours stays cheap.
"""
from __future__ import annotations

import heapq
import random
from dataclasses import dataclass, field
from typing import Any, Callable

from ..config import targets
from ..events import EventLog, iso_utc, uuid7

ASSUMPTIONS = {
    "eval_interval_ms": "Edge link monitor evaluates every 10 ms.",
    "islanding_processing_ms": "Islanding takes 10-40 ms of processing after the trigger.",
    "restore_stable_ms": "A link must be healthy for 200 ms before the node leaves ISOLATED.",
    "takeover_processing_ms": "N+1 takeover takes 40-90 ms after detection.",
    "core_switch_ms": "Core failover moves sessions and tunnels in 1.5-3.5 s.",
    "transport": "The backhaul transport retransmits, so loss below the trigger loses no data.",
}

HEALTHY, DEGRADED, ISOLATED, FAILOVER_ACTIVE = "HEALTHY", "DEGRADED", "ISOLATED", "FAILOVER_ACTIVE"


# --------------------------------------------------------------------------- telemetry ranges
@dataclass
class SeqRanges:
    """Ordered list of delivered [start, end) sequence ranges."""
    ranges: list[tuple[int, int]] = field(default_factory=list)

    def add(self, start: int, end: int) -> None:
        if end > start:
            self.ranges.append((start, end))

    def total(self) -> int:
        return sum(e - s for s, e in self.ranges)

    def check_contiguous(self, expected_end: int) -> dict[str, Any]:
        """Order, duplicates and gaps versus 0..expected_end."""
        out_of_order = dup = 0
        cursor = 0
        gaps: list[tuple[int, int]] = []
        for s, e in self.ranges:
            if s < cursor:
                if e <= cursor:
                    dup += e - s
                else:
                    dup += cursor - s
                    cursor = e
                out_of_order += 1
                continue
            if s > cursor:
                gaps.append((cursor, s))
            cursor = e
        if cursor < expected_end:
            gaps.append((cursor, expected_end))
        return {"ordered": out_of_order == 0, "duplicates": dup, "gaps": gaps}


# --------------------------------------------------------------------------- nodes
@dataclass
class EdgeNode:
    name: str
    role: str                       # "primary" | "standby"
    powered: bool = True
    heartbeats_enabled: bool = True
    drop_next_heartbeats: int = 0
    attestation_valid: bool = True
    fenced: bool = False
    degraded: bool = False


@dataclass
class Backhaul:
    up: bool = True
    loss_pct: float = 0.0
    latency_ms: float = 4.0


class Simulator:
    def __init__(self, seed: int = 0, tracks: int | None = None, region: str = "US-SW") -> None:
        cfg = targets()
        self.cfg = cfg
        self.rng = random.Random(seed)
        self.now = 0
        self.log = EventLog()
        self._queue: list[tuple[int, int, Callable[[], None]]] = []
        self._qn = 0
        self.region = region

        # ---- edge cluster (one region, N+1)
        self.edge_a = EdgeNode("EDGE-US-SW-04", "primary")
        self.edge_b = EdgeNode("EDGE-US-SW-05", "standby")
        self.vip_owner = self.edge_a
        self.backhaul = Backhaul()
        self.edge_status = HEALTHY
        self.isolated_since: int | None = None
        self._loss_over_since: int | None = None
        self._link_ok_since: int | None = 0
        self._islanding_pending = False
        self._last_hb = 0
        self._next_hb = cfg["n_plus_1"]["heartbeat_interval_ms"]
        self._misses_reported = 0
        self._failover_pending = False

        # ---- telemetry
        self.tracks = tracks if tracks is not None else cfg["baseline"]["concurrent_tracks"]
        self.hz = cfg["baseline"]["track_update_hz"]
        self.track_ids = [f"TRK-{i:05d}" for i in range(self.tracks)]
        self.track_state = {t: 0 for t in self.track_ids}   # update counter per track
        self.seq = 0
        self._seq_frac = 0.0
        self.buffer = SeqRanges()
        self.core_received = SeqRanges()
        self.updates_by_second: dict[int, int] = {}

        # ---- credentials (cached at the edge for islanding)
        self.revoked_at_core: set[str] = set()

        # ---- command core (4.3)
        self.core_active = "CORE-REGION-1"
        self.core_standby = "CORE-REGION-2"
        self.core_up = {"CORE-REGION-1": True, "CORE-REGION-2": True}
        self.raft_members = {"CORE-REGION-1": 1, "CORE-REGION-2": 1, "CORE-REGION-3": 1}
        self.core_store = {"CORE-REGION-1": set(), "CORE-REGION-2": set()}
        self.acked_writes: list[int] = []
        self.sessions_on: str = self.core_active
        self._core_failover_pending = False
        self.predicted_score = 0.0
        self._resynced: set[str] = set()

        # ---- directory / sessions (FR-3.1, TC-G-04)
        self.directory_up = True
        self.sessions: set[str] = set()

        # ---- edge storage (TC-G-12)
        self.disk_used_pct = 40.0
        self._disk_alarmed = False
        self.dropped_events = 0

        # ---- alerting (FR-4.2, TC-G-14)
        self.alert_service_up = True
        self._watchdog_fired = False

        # ---- zero-trust security (Section 4.4); imported here to avoid a cycle
        from .security import SecurityModel
        self.sec = SecurityModel(self)

        self._emit_health(self.edge_a, HEALTHY)

    # ------------------------------------------------------------------ alerts
    def raise_alert(self, priority: str, message: str,
                    audience: tuple[str, ...] = ("ATC Shift Supervisors",)) -> None:
        """Deliver an alert, or, if the alert service is down, let the watchdog surface that."""
        if self.alert_service_up:
            self.log.emit(self.now, "alerts", "alert", priority=priority, message=message,
                          audience=list(audience))
            return
        self.log.emit(self.now, "alerts", "alert_undelivered", priority=priority, message=message)
        if not self._watchdog_fired:
            self._watchdog_fired = True
            self.schedule(2000, lambda: self.log.emit(
                self.now, "watchdog", "watchdog_alert", path="console-banner",
                message="Alert service not delivering; check consoles directly"))

    @property
    def wan_ok(self) -> bool:
        """The edge can reach a command core: backhaul up and at least one core alive."""
        return self.backhaul.up and any(self.core_up.values())

    # ------------------------------------------------------------------ clock
    def schedule(self, delay_ms: int, fn: Callable[[], None]) -> None:
        self._qn += 1
        heapq.heappush(self._queue, (self.now + delay_ms, self._qn, fn))

    def advance(self, ms: int, step: int = 10) -> None:
        """Move virtual time forward, evaluating the system every `step` ms."""
        end = self.now + ms
        while self.now < end:
            nxt = min(self.now + step, end)
            while self._queue and self._queue[0][0] <= nxt:
                t, _, fn = heapq.heappop(self._queue)
                self._tick_to(t)
                fn()
            self._tick_to(nxt)

    def _tick_to(self, t: int) -> None:
        if t <= self.now:
            return
        dt = t - self.now
        self.now = t
        self._heartbeats()
        self._link_monitor()
        self._telemetry(dt)
        self._disk_monitor()

    # ------------------------------------------------------------------ events
    def _emit_health(self, node: EdgeNode, status: str) -> None:
        payload = {
            "schema_version": "1.0.0",
            "timestamp_utc": iso_utc(self.now),
            "node_id": node.name,
            "region": self.region,
            "status": status,
            "metrics": {
                "cpu_utilization_pct": round(35 + self.rng.random() * 10, 1),
                "memory_utilization_pct": round(48 + self.rng.random() * 8, 1),
                "packet_loss_pct": 100.0 if not self.backhaul.up else float(self.backhaul.loss_pct),
                "backhaul_latency_ms": float(self.backhaul.latency_ms),
                "hsm_attestation_valid": node.attestation_valid,
            },
            "predicted_failure_probability_1h": float(self.predicted_score),
        }
        self.log.emit(self.now, node.name, "health", status=status, payload=payload)

    def _audit(self, principal: str, action: str, resource: str, decision: str,
               indicators: list[str], response: str, role: str = "ATC_OPERATOR",
               device: str = "TPM-SIM-0001") -> dict[str, Any]:
        payload = {
            "schema_version": "1.0.0",
            "audit_id": uuid7(self.now, self.rng.randbytes(10)),
            "timestamp_utc": iso_utc(self.now),
            "actor": {"principal_id": principal, "role": role,
                      "device_fingerprint": device, "source_ip": "10.20.4.17"},
            "action": action,
            "resource": resource,
            "decision": decision,
            "threat_indicators": indicators,
            "automated_response_taken": response,
        }
        self.log.emit(self.now, "audit", "audit", decision=decision, action=action, payload=payload)
        self.sec.worm.append(payload)
        return payload

    # ------------------------------------------------------------------ 4.1 islanding
    def _link_monitor(self) -> None:
        isl = self.cfg["islanding"]
        bad_loss = self.backhaul.up and self.backhaul.loss_pct > isl["loss_pct_threshold"]
        if bad_loss:
            if self._loss_over_since is None:
                self._loss_over_since = self.now
        else:
            self._loss_over_since = None

        triggered = (not self.wan_ok) or (
            self._loss_over_since is not None and self.now - self._loss_over_since >= isl["loss_window_ms"]
        )
        if triggered and self.edge_status != ISOLATED and not self._islanding_pending:
            self._islanding_pending = True
            cause = ("WAN_SEVERED" if not self.backhaul.up else
                     "CORE_UNREACHABLE" if not self.wan_ok else "PACKET_LOSS")
            self.log.emit(self.now, self.vip_owner.name, "islanding_triggered", cause=cause)
            self.schedule(self.rng.randint(10, 40), lambda: self._enter_isolated(cause))

        link_ok = self.wan_ok and not bad_loss
        if link_ok:
            if self._link_ok_since is None:
                self._link_ok_since = self.now
        else:
            self._link_ok_since = None
        if (self.edge_status == ISOLATED and link_ok and self._link_ok_since is not None
                and self.now - self._link_ok_since >= 200):
            self._leave_isolated()

    def _enter_isolated(self, cause: str) -> None:
        self._islanding_pending = False
        if self.edge_status == ISOLATED:
            return
        self.edge_status = ISOLATED
        self.isolated_since = self.now
        self._emit_health(self.vip_owner, ISOLATED)
        self.log.emit(self.now, self.vip_owner.name, "status", status=ISOLATED, cause=cause)

    def _leave_isolated(self) -> None:
        # chronological replay of the encrypted ring buffer, then live telemetry resumes
        replayed = self.buffer.total()
        for s, e in self.buffer.ranges:
            self.core_received.add(s, e)
        self.buffer = SeqRanges()
        self.edge_status = HEALTHY
        self.isolated_since = None
        self._emit_health(self.vip_owner, HEALTHY)
        self.log.emit(self.now, self.vip_owner.name, "status", status=HEALTHY, replayed=replayed)

    # ------------------------------------------------------------------ telemetry
    def _telemetry(self, dt: int) -> None:
        node = self.vip_owner
        if not node.powered or node.fenced:
            return
        exact = self.tracks * self.hz * dt / 1000 + self._seq_frac
        n = int(exact)
        self._seq_frac = exact - n
        if n <= 0:
            return
        start, end = self.seq, self.seq + n
        self.seq = end
        sec = (self.now - dt) // 1000           # steps divide 1000 ms, so no interval spans two seconds
        self.updates_by_second[sec] = self.updates_by_second.get(sec, 0) + n
        if self.edge_status == ISOLATED or not self.wan_ok:
            if self.disk_used_pct >= 100:
                # Assumption: when storage is full the newest telemetry is dropped and counted.
                if self.dropped_events == 0:
                    self.log.emit(self.now, node.name, "buffer_drop", policy="DROP_NEWEST")
                self.dropped_events += n
            else:
                self.buffer.add(start, end)
        else:
            self.core_received.add(start, end)

    def _disk_monitor(self) -> None:
        if self.disk_used_pct >= 90 and not self._disk_alarmed:
            self._disk_alarmed = True
            self.log.emit(self.now, self.vip_owner.name, "disk_alarm", used_pct=self.disk_used_pct)
            self.raise_alert("P2", f"{self.vip_owner.name} storage {self.disk_used_pct:.0f}% full")

    def update_rate_hz(self, from_s: int, to_s: int) -> float:
        """Worst per-track update rate over whole seconds [from_s, to_s)."""
        rates = [self.updates_by_second.get(s, 0) / self.tracks for s in range(from_s, to_s)]
        return min(rates) if rates else 0.0

    # ------------------------------------------------------------------ credentials
    def edge_login(self, principal: str) -> str:
        isl = self.cfg["islanding"]
        if self.edge_status == ISOLATED:
            age_ms = self.now - (self.isolated_since or self.now)
            ok = age_ms <= isl["credential_cache_hours"] * 3_600_000
            decision = "ALLOW" if ok else "DENY"
            reason = [] if ok else ["CACHED_CREDENTIAL_EXPIRED"]
        else:
            ok = principal not in self.revoked_at_core
            decision = "ALLOW" if ok else "DENY"
            reason = [] if ok else ["CREDENTIAL_REVOKED"]
        self._audit(principal, "AUTH_CHALLENGE", f"edge-console/{self.vip_owner.name}", decision,
                    reason, "NONE" if ok else "SESSION_REJECTED")
        return decision

    # ------------------------------------------------------------------ 4.2 N+1 failover
    def _heartbeats(self) -> None:
        n2 = self.cfg["n_plus_1"]
        interval = n2["heartbeat_interval_ms"]
        primary = self.vip_owner
        while self._next_hb <= self.now:
            sent = primary.powered and primary.heartbeats_enabled and not primary.fenced
            if sent and primary.drop_next_heartbeats > 0:
                primary.drop_next_heartbeats -= 1
                sent = False
            if sent:
                self._last_hb = self._next_hb
                self._misses_reported = 0
            self._next_hb += interval
        misses = (self.now - self._last_hb) // interval
        if misses > self._misses_reported and not self._failover_pending:
            self._misses_reported = misses
            if misses < n2["missed_heartbeats"]:
                self.log.emit(self.now, self.standby().name, "heartbeat_missed", misses=int(misses))
            else:
                self._detect_failure("MISSED_HEARTBEATS")

    def standby(self) -> EdgeNode:
        return self.edge_b if self.vip_owner is self.edge_a else self.edge_a

    def _detect_failure(self, cause: str) -> None:
        if self._failover_pending:
            return
        self._failover_pending = True
        self.log.emit(self.now, self.standby().name, "failure_detected", cause=cause)
        self.schedule(self.rng.randint(40, 90), lambda: self._takeover(cause))

    def _takeover(self, cause: str) -> None:
        old, new = self.vip_owner, self.standby()
        if not new.powered or new.degraded or not new.attestation_valid:
            self.log.emit(self.now, new.name, "takeover_refused", reason="STANDBY_UNHEALTHY")
            self.raise_alert("P1", f"N+1 failover impossible in {self.region}: no healthy standby")
            self._failover_pending = False
            return
        self.vip_owner = new
        old.role, new.role = "standby", "primary"
        old.fenced = True                       # out-of-band BMC/IPMI fence
        self._failover_pending = False
        self._last_hb = self.now
        self._next_hb = self.now + self.cfg["n_plus_1"]["heartbeat_interval_ms"]
        self._misses_reported = 0
        self.log.emit(self.now, new.name, "takeover", vip=new.name, cause=cause)
        self.log.emit(self.now, old.name, "fenced", via="BMC/IPMI")
        self._emit_health(new, FAILOVER_ACTIVE)
        if cause == "ATTESTATION_FAILURE":
            self._audit("svc:edge-ha", "CONFIG_PUSH", f"vip/{self.region}", "QUARANTINE",
                        ["HSM_ATTESTATION_FAILED"], f"N+1 failover to {new.name}; {old.name} fenced")

    def fail_attestation(self, node: EdgeNode) -> None:
        node.attestation_valid = False
        if node is self.vip_owner:
            self._detect_failure("ATTESTATION_FAILURE")

    def restart_services(self, node: EdgeNode) -> bool:
        """A fenced node trying to come back on its own must not reclaim the VIP."""
        if node.fenced:
            self.log.emit(self.now, node.name, "vip_claim_rejected", reason="FENCED")
            return False
        return True

    def readmit(self, node: EdgeNode) -> bool:
        """Re-admit a repaired node. It must pass attestation and only ever returns as standby."""
        if not node.attestation_valid:
            self.log.emit(self.now, node.name, "readmit_refused", reason="ATTESTATION_INVALID")
            return False
        node.fenced = False
        node.powered = True
        node.heartbeats_enabled = True
        node.role = "standby"
        self.log.emit(self.now, node.name, "readmitted", role="standby")
        return True

    # ------------------------------------------------------------------ 4.3 core failover
    def core_write(self, n: int = 1) -> int:
        """Synchronous replication: a write is acknowledged only when both cores hold it."""
        quorum = sum(self.raft_members.values()) >= 2
        acked = 0
        for _ in range(n):
            if not quorum or not self.core_up[self.core_active]:
                self.log.emit(self.now, self.core_active, "write_rejected",
                              reason="NO_QUORUM" if not quorum else "CORE_DOWN")
                return acked
            wid = len(self.acked_writes)
            self.core_store[self.core_active].add(wid)
            if self.core_up[self.core_standby]:
                self.core_store[self.core_standby].add(wid)
            self.acked_writes.append(wid)
            acked += 1
        return acked

    def core_outage(self, core: str | None = None) -> None:
        core = core or self.core_active
        self.core_up[core] = False
        self.raft_members[core] = 0
        self.log.emit(self.now, core, "core_down")
        if core == self.core_active:
            self._start_core_failover("SITE_OUTAGE")

    def inject_predicted_score(self, score: float) -> None:
        self.predicted_score = score
        self.log.emit(self.now, self.core_active, "predicted_score", score=score)
        if score > self.cfg["core_failover"]["predicted_failure_threshold"]:
            self._start_core_failover(f"PREDICTED_FAILURE score={score}")

    def remove_raft_members(self, names: list[str]) -> None:
        for n in names:
            self.raft_members[n] = 0
        if sum(self.raft_members.values()) < 2:
            self.raise_alert("P1", "Core state store lost quorum")

    def _start_core_failover(self, cause: str) -> None:
        if self._core_failover_pending:
            return
        self._core_failover_pending = True
        self.log.emit(self.now, self.core_active, "core_failover_started", cause=cause)
        self.schedule(self.rng.randint(1500, 3500), lambda: self._core_switch(cause))

    def _core_switch(self, cause: str) -> None:
        self.core_active, self.core_standby = self.core_standby, self.core_active
        self.sessions_on = self.core_active
        self._core_failover_pending = False
        self.log.emit(self.now, self.core_active, "core_failover_complete", cause=cause,
                      sessions_on=self.sessions_on, tunnels_on=self.core_active)

    def core_restore(self, core: str) -> None:
        """Bring a failed core back. It resyncs from the active core before it may take traffic."""
        self.core_up[core] = True
        self.raft_members[core] = 1
        missing = len(self.core_store[self.core_active] - self.core_store[core])
        self.core_store[core] |= self.core_store[self.core_active]
        self._resynced.add(core)
        self.log.emit(self.now, core, "core_resynced", copied_writes=missing,
                      missing_after=len(self.core_store[self.core_active] - self.core_store[core]))

    def core_failback(self) -> bool:
        """Controlled return of traffic to the restored core; refused until it has resynced."""
        target = self.core_standby
        if target not in self._resynced or not self.core_up[target]:
            self.log.emit(self.now, target, "failback_refused", reason="NOT_RESYNCED")
            return False
        self._start_core_failover("FAILBACK")
        return True

    # ------------------------------------------------------------------ directory (FR-3.1)
    def core_login(self, principal: str) -> str:
        if not self.directory_up:
            decision, ind, resp = "DENY", ["DIRECTORY_UNAVAILABLE"], "LOGIN_DEFERRED"
        elif principal in self.revoked_at_core:
            decision, ind, resp = "DENY", ["CREDENTIAL_REVOKED"], "SESSION_REJECTED"
        else:
            decision, ind, resp = "ALLOW", [], "NONE"
            self.sessions.add(principal)
        self._audit(principal, "AUTH_CHALLENGE", f"core/{self.core_active}", decision, ind, resp)
        return decision

    def session_active(self, principal: str) -> bool:
        return principal in self.sessions and principal not in self.revoked_at_core

    def directory_outage(self) -> None:
        self.directory_up = False
        self.log.emit(self.now, "directory", "directory_down")
        self.raise_alert("P1", "Directory service (LDAP/OIDC) unavailable")

    def revoke_at_core(self, principal: str) -> None:
        """Revocation reaches the core immediately; an isolated edge cannot receive it."""
        self.revoked_at_core.add(principal)
        self.sessions.discard(principal)
        self.log.emit(self.now, "core", "credential_revoked", principal=principal,
                      edge_reachable=self.wan_ok and self.edge_status != ISOLATED)

    def fill_disk(self, used_pct: float) -> None:
        self.disk_used_pct = min(100.0, used_pct)
