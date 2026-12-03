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
    "revocation_push_ms": "A revocation reaches a connected edge 50-400 ms after it is made at the core.",
    "revocation_pull_ms": "On reconnect the edge pulls the revocation list in 50-300 ms.",
    "predictor_eval_interval_ms": "The failure predictor evaluates every 10 s.",
    "core_metric_alarms": "Core metric alarm thresholds: CPU >= 90 %, memory >= 90 %.",
    "neighbor": "Each site has one paired neighbor (EDGE-US-SW-07); re-homing takes 300-1200 ms.",
    "no_coverage_ms": "When re-homing is impossible, NO COVERAGE is declared 100-600 ms after both nodes are lost.",
    "reconnect_sessions": "After reconnect, on-site sessions stay read-only until the operator logs in again.",
    "edge_clock": "The edge checks its wall clock against the core's time every 1 s (hold-over on its "
                  "monotonic clock while isolated, which a step of the wall clock does not move).",
}

PREDICTOR_EVAL_MS = 10_000
CORE_METRIC_ALARMS = {"cpu_utilization_pct": 90.0, "memory_utilization_pct": 90.0}
SUPERVISORS = {"sup.okafor", "sup.lindqvist"}      # principals with the shift-supervisor role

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
class EdgeSession:
    principal: str
    local: bool                     # console physically at the site
    mode: str = "CONTROL"           # "CONTROL" | "READ_ONLY"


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
        self.buffer_stamps: dict[int, int] = {}      # range start -> edge wall-clock stamp (ms)
        self.core_received = SeqRanges()
        self.updates_by_second: dict[int, int] = {}

        # ---- strict access at the edge (Design Principle; DD-01). No login is ever cached.
        self.revoked_at_core: set[str] = set()
        self.edge_revoked: set[str] = set()          # the revocation list as the edge knows it
        self._local_revocations: set[str] = set()    # made on-site while isolated; synced on reconnect
        self.edge_sessions: dict[str, EdgeSession] = {}
        self.control_grants: dict[str, int] = {}     # principal -> grant expiry (ms)
        self._isolated_actions: list[tuple[str, int]] = []
        self._revocations_synced = True
        self._pull_pending = False
        self._lat_iso_since: int | None = None
        self._lat_deg_since: int | None = None
        self._isolation_cause: str | None = None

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
        self._score_core = self.core_active
        self._pred_run: list[int] = []
        self._caution_raised = False
        self._resynced: set[str] = set()
        self.core_nodes = {"CORE-REGION-1": 3, "CORE-REGION-2": 3}     # consensus nodes per region
        self._node_lost_since: dict[str, int | None] = {"CORE-REGION-1": None, "CORE-REGION-2": None}
        self.commit_latency_ms = {"CORE-REGION-1": 8.0, "CORE-REGION-2": 8.0}
        self._commit_over_since: dict[str, int | None] = {"CORE-REGION-1": None, "CORE-REGION-2": None}
        self.core_status = {"CORE-REGION-1": HEALTHY, "CORE-REGION-2": HEALTHY}
        self.core_alarms: dict[str, set[str]] = {"CORE-REGION-1": set(), "CORE-REGION-2": set()}

        # ---- dual edge loss (Section 4.5; DD-04)
        self.neighbor = "EDGE-US-SW-07"
        self.neighbor_available = True
        self.rehomed_to: str | None = None
        self.coverage = "LIVE"                       # "LIVE" | "LOST" | "REHOMED" | "NO_COVERAGE"

        # ---- directory / sessions (FR-3.1, TC-G-04)
        self.directory_up = True
        self.sessions: set[str] = set()

        # ---- edge storage (TC-G-12)
        self.disk_used_pct = 40.0
        self._disk_alarmed = False
        self.dropped_events = 0

        # ---- edge clock (TC-G-03, HZ-1): offset of the edge's wall clock from true (core) time
        self.time_sync_running = True
        self.edge_clock_offset_ms = 0
        self.clock_alarm: dict[str, Any] | None = None
        self._clock_next = 0
        self._clock_ok_since: int | None = None

        # ---- alerting (FR-4.2, TC-G-14)
        self.alert_service_up = True
        self._watchdog_fired = False

        # ---- zero-trust security (Section 4.4); imported here to avoid a cycle
        from .security import SecurityModel
        self.sec = SecurityModel(self)

        self._emit_health(self.edge_a, HEALTHY)
        self.schedule(PREDICTOR_EVAL_MS, self._predictor_loop)

    # ------------------------------------------------------------------ alerts
    def raise_alert(self, priority: str, message: str,
                    audience: tuple[str, ...] = ("ATC Shift Supervisors",), **extra: Any) -> None:
        """Deliver an alert, or, if the alert service is down, let the watchdog surface that."""
        if self.alert_service_up:
            self.log.emit(self.now, "alerts", "alert", priority=priority, message=message,
                          audience=list(audience), **extra)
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
        self._core_monitor()
        self._clock_monitor()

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

        # DD-03 latency trigger: > 250 ms for >= 1 s islands; 100-250 ms for >= 1 s is DEGRADED.
        lat = self.backhaul.latency_ms if self.backhaul.up else 0.0
        over_iso = lat > isl["latency_isolate_ms"]
        over_deg = isl["latency_degraded_ms"] < lat <= isl["latency_isolate_ms"]
        self._lat_iso_since = (self._lat_iso_since if self._lat_iso_since is not None else self.now) if over_iso else None
        self._lat_deg_since = (self._lat_deg_since if self._lat_deg_since is not None else self.now) if over_deg else None
        lat_trigger = self._lat_iso_since is not None and self.now - self._lat_iso_since >= isl["latency_window_ms"]

        triggered = (not self.wan_ok) or lat_trigger or (
            self._loss_over_since is not None and self.now - self._loss_over_since >= isl["loss_window_ms"]
        )
        if triggered and self.edge_status != ISOLATED and not self._islanding_pending:
            self._islanding_pending = True
            cause = ("WAN_SEVERED" if not self.backhaul.up else
                     "CORE_UNREACHABLE" if not self.wan_ok else
                     "HIGH_LATENCY" if lat_trigger else "PACKET_LOSS")
            self.log.emit(self.now, self.vip_owner.name, "islanding_triggered", cause=cause)
            self.schedule(self.rng.randint(10, 40), lambda: self._enter_isolated(cause))

        if self.edge_status == HEALTHY and self._lat_deg_since is not None \
                and self.now - self._lat_deg_since >= isl["latency_window_ms"]:
            self.edge_status = DEGRADED
            self._emit_health(self.vip_owner, DEGRADED)
            self.log.emit(self.now, self.vip_owner.name, "status", status=DEGRADED, cause="HIGH_LATENCY")
            self.raise_alert("CAUTION", f"{self.vip_owner.name} backhaul latency {lat:.0f} ms")
        elif self.edge_status == DEGRADED and lat <= isl["latency_degraded_ms"]:
            self.edge_status = HEALTHY
            self._emit_health(self.vip_owner, HEALTHY)
            self.log.emit(self.now, self.vip_owner.name, "status", status=HEALTHY)

        link_ok = self.wan_ok and not bad_loss and lat <= isl["rejoin_latency_ms"]
        if link_ok:
            if self._link_ok_since is None:
                self._link_ok_since = self.now
        else:
            self._link_ok_since = None
        if self.edge_status == ISOLATED and link_ok and not self._revocations_synced \
                and not self._pull_pending:
            # DD-01 step 6: pull the revocation list before anything else happens on reconnect.
            self._pull_pending = True
            self.schedule(self.rng.randint(50, 300), self._sync_revocations)
        stable = isl["rejoin_stable_ms"] if self._isolation_cause == "HIGH_LATENCY" else 200
        if (self.edge_status == ISOLATED and link_ok and self._link_ok_since is not None
                and self._revocations_synced and self.now - self._link_ok_since >= stable):
            self._leave_isolated()

    def _enter_isolated(self, cause: str) -> None:
        self._islanding_pending = False
        if self.edge_status == ISOLATED:
            return
        self.edge_status = ISOLATED
        self.isolated_since = self.now
        self._isolation_cause = cause
        self._revocations_synced = False
        self._emit_health(self.vip_owner, ISOLATED)
        self.log.emit(self.now, self.vip_owner.name, "status", status=ISOLATED, cause=cause)
        if cause == "HIGH_LATENCY":
            self.raise_alert("WARNING", f"{self.vip_owner.name} islanded: backhaul latency "
                                        f"{self.backhaul.latency_ms:.0f} ms")
        # DD-01 step 2: end remote sessions, drop every on-site session to read-only.
        remote = [p for p, s in self.edge_sessions.items() if not s.local]
        for p in remote:
            del self.edge_sessions[p]
        for s in self.edge_sessions.values():
            s.mode = "READ_ONLY"
        self.log.emit(self.now, self.vip_owner.name, "sessions_read_only",
                      read_only=len(self.edge_sessions), remote_ended=len(remote))

    def _leave_isolated(self) -> None:
        # replay of the encrypted ring buffer, then live telemetry resumes. Ordered by sequence
        # number, never by the edge clock's stamps (HZ-1: the clock may have jumped).
        replayed = self.buffer.total()
        for s, e in sorted(self.buffer.ranges, key=lambda r: r[0]):
            self.core_received.add(s, e)
        self.buffer = SeqRanges()
        self.buffer_stamps = {}
        self.edge_status = HEALTHY
        self.isolated_since = None
        self._isolation_cause = None
        self.control_grants.clear()
        self._emit_health(self.vip_owner, HEALTHY)
        self.log.emit(self.now, self.vip_owner.name, "status", status=HEALTHY, replayed=replayed)

    # ------------------------------------------------------------------ telemetry
    def _telemetry(self, dt: int) -> None:
        node = self.vip_owner
        if (not node.powered or node.fenced) and self.rehomed_to is None:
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
                self.buffer_stamps[start] = self.edge_wall_ms
        else:
            self.core_received.add(start, end)

    def _disk_monitor(self) -> None:
        if self.disk_used_pct >= 90 and not self._disk_alarmed:
            self._disk_alarmed = True
            self.log.emit(self.now, self.vip_owner.name, "disk_alarm", used_pct=self.disk_used_pct)
            self.raise_alert("P2", f"{self.vip_owner.name} storage {self.disk_used_pct:.0f}% full")

    # ------------------------------------------------------------------ edge clock (TC-G-03)
    @property
    def edge_wall_ms(self) -> int:
        """The edge's wall clock (virtual ms): true time plus whatever it has drifted or been stepped."""
        return self.now + self.edge_clock_offset_ms

    def stop_time_sync(self) -> None:
        self.time_sync_running = False
        self.log.emit(self.now, self.vip_owner.name, "time_sync_stopped")

    def drift_clock(self, ms: int) -> None:
        self.edge_clock_offset_ms += int(ms)
        self.log.emit(self.now, self.vip_owner.name, "clock_stepped", ms=int(ms),
                      step_ms=self.edge_clock_offset_ms)

    def _clock_monitor(self) -> None:
        """HZ-1: |offset| >= 2 s raises a Warning; it clears after 10 s under 2 s. Connected the
        offset is read against the core's time; isolated it is held over on the monotonic clock,
        which sees a step of the wall clock just the same."""
        c = self.cfg["clock"]
        if self.now < self._clock_next:
            return
        self._clock_next = self.now + c["check_every_ms"]
        offset = self.edge_clock_offset_ms
        source = "CORE" if self.wan_ok and self.edge_status != ISOLATED else "HOLDOVER"
        node = self.vip_owner.name
        if abs(offset) >= c["drift_alarm_ms"]:
            self._clock_ok_since = None
            if self.clock_alarm is None:
                self.clock_alarm = {"alarm": "CLOCK_DRIFT", "offset_ms": offset, "reference": source}
                self.log.emit(self.now, node, "clock_alarm", **self.clock_alarm)
                self.raise_alert("WARNING", f"{node} clock is {offset / 1000:+.1f} s off the core's time; "
                                            "islanding and replay stay ordered by sequence number")
            else:
                self.clock_alarm.update(offset_ms=offset, reference=source)
        elif self.clock_alarm is not None:
            if self._clock_ok_since is None:
                self._clock_ok_since = self.now
            if self.now - self._clock_ok_since >= c["clear_after_ms"]:
                self.log.emit(self.now, node, "clock_alarm_cleared", was=self.clock_alarm["alarm"],
                              offset_ms=offset)
                self.clock_alarm = None
                self._clock_ok_since = None

    def clock_status(self) -> dict[str, Any]:
        return {"alarm": dict(self.clock_alarm) if self.clock_alarm else None,
                "estimate": {"offset_ms": self.edge_clock_offset_ms},
                "step_ms": self.edge_clock_offset_ms}

    def update_rate_hz(self, from_s: int, to_s: int) -> float:
        """Worst per-track update rate over whole seconds [from_s, to_s)."""
        rates = [self.updates_by_second.get(s, 0) / self.tracks for s in range(from_s, to_s)]
        return min(rates) if rates else 0.0

    # ------------------------------------------------------------------ strict access (DD-01)
    def edge_login(self, principal: str, local: bool = True) -> str:
        """No login is ever accepted from cached credentials. While isolated, nothing logs in."""
        if self.edge_status == ISOLATED:
            decision = "DENY"
            ind = ["NO_CACHED_LOGIN"] if local else ["EDGE_ISOLATED_REMOTE"]
            resp = "LOGIN_REFUSED_ISOLATED"
        elif principal in self.edge_revoked:
            decision, ind, resp = "DENY", ["CREDENTIAL_REVOKED"], "SESSION_REJECTED"
        else:
            decision, ind, resp = "ALLOW", [], "NONE"
            self.edge_sessions[principal] = EdgeSession(principal, local)
        self._audit(principal, "AUTH_CHALLENGE", f"edge-console/{self.vip_owner.name}", decision, ind, resp)
        return decision

    def edge_session_mode(self, principal: str) -> str | None:
        s = self.edge_sessions.get(principal)
        return s.mode if s else None

    def edge_control_grant(self, principal: str, hw_token: bool, cosigner: str | None,
                           cosigner_hw_token: bool = True, minutes: int = 15) -> str:
        """Isolated-mode control: the operator's hardware card plus an on-site supervisor co-sign."""
        cap = self.cfg["access"]["control_grant_minutes_max"]
        ok = (self.edge_status == ISOLATED and hw_token and cosigner in SUPERVISORS
              and cosigner != principal and cosigner_hw_token
              and principal not in self.edge_revoked and cosigner not in self.edge_revoked)
        if ok:
            mins = min(minutes, cap)
            self.control_grants[principal] = self.now + mins * 60_000
            ind, resp = [], f"CONTROL_GRANTED {mins} min; co-signed by {cosigner}"
        else:
            ind, resp = ["TWO_PERSON_CHECK_FAILED"], "CONTROL_REFUSED"
        self._audit(principal, "CONTROL_GRANT", f"edge-console/{self.vip_owner.name}",
                    "ALLOW" if ok else "DENY", ind, resp)
        return "ALLOW" if ok else "DENY"

    def edge_control(self, principal: str, action: str = "TRACK_OVERRIDE") -> str:
        """A control action at the edge console. Seeing never needs this; controlling always does."""
        if self.edge_status == ISOLATED:
            exp = self.control_grants.get(principal)
            ok = exp is not None and self.now < exp and principal not in self.edge_revoked
        else:
            s = self.edge_sessions.get(principal)
            ok = s is not None and s.mode == "CONTROL" and principal not in self.edge_revoked
        if ok and self.edge_status == ISOLATED:
            self._isolated_actions.append((principal, self.now))
        self._audit(principal, action, f"edge-console/{self.vip_owner.name}",
                    "ALLOW" if ok else "DENY", [] if ok else ["NO_VERIFIED_CONTROL"],
                    "NONE" if ok else "ACTION_REFUSED")
        return "ALLOW" if ok else "DENY"

    def edge_revoke_local(self, principal: str, supervisor: str) -> bool:
        """An on-site supervisor revokes a credential; immediate, synced to the core on reconnect."""
        if supervisor not in SUPERVISORS:
            return False
        self._apply_edge_revocation(principal)
        if self.edge_status == ISOLATED:
            self._local_revocations.add(principal)
        else:
            self.revoked_at_core.add(principal)
        return True

    def _apply_edge_revocation(self, principal: str) -> None:
        self.edge_revoked.add(principal)
        self.edge_sessions.pop(principal, None)
        self.control_grants.pop(principal, None)
        self.log.emit(self.now, self.vip_owner.name, "edge_revocation_applied", principal=principal)

    def _sync_revocations(self) -> None:
        """Reconnect step 1: apply the core's list, push local ones, flag isolated-mode actions."""
        self._pull_pending = False
        newly = sorted(self.revoked_at_core - self.edge_revoked)
        for p in newly:
            self._apply_edge_revocation(p)
        self.revoked_at_core |= self._local_revocations
        self._local_revocations.clear()
        self.log.emit(self.now, self.vip_owner.name, "revocation_list_applied", principals=newly)
        for p, t in self._isolated_actions:
            if p in self.revoked_at_core:
                self._audit(p, "CONTROL_ACTION_REVIEW", f"edge-console/{self.vip_owner.name}", "DENY",
                            ["REVOKED_WHILE_ISOLATED"], f"flagged action at {iso_utc(t)}")
                self.raise_alert("P1", f"{p} acted while isolated after revocation at the core",
                                 audience=("Security Operations", "ATC Shift Supervisors"))
        self._isolated_actions.clear()
        self._revocations_synced = True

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
            self._site_lost()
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
        """Override the predictor's output for the active core. It acts only at evaluations."""
        self.predicted_score = score
        self._score_core = self.core_active
        self.log.emit(self.now, self.core_active, "predicted_score", score=score)

    def _predictor_loop(self) -> None:
        self._evaluate_predictor()
        self.schedule(PREDICTOR_EVAL_MS, self._predictor_loop)

    def _corroboration(self) -> str | None:
        c = self.core_active
        if self.core_status[c] == DEGRADED:
            return "DEGRADED"
        if self.core_alarms[c]:
            return "METRIC_ALARM:" + ",".join(sorted(self.core_alarms[c]))
        return None

    def _evaluate_predictor(self) -> None:
        """DD-02: a score alone never fails over; it must be sustained AND corroborated."""
        cf = self.cfg["core_failover"]
        score = self.predicted_score if self._score_core == self.core_active else 0.0
        if score <= cf["predicted_failure_threshold"] or self._core_failover_pending:
            self._pred_run = []
            self._caution_raised = False
            return
        self._pred_run.append(self.now)
        corroborated = self._corroboration()
        sustained = (len(self._pred_run) >= cf["predicted_sustain_evaluations"]
                     and self._pred_run[-1] - self._pred_run[0] >= cf["predicted_sustain_ms_min"])
        self.log.emit(self.now, self.core_active, "predictor_eval", score=score,
                      consecutive=len(self._pred_run), corroborated=corroborated)
        if sustained and corroborated:
            decision, resp = "ALLOW", f"CORE_FAILOVER score={score} corroborated_by={corroborated}"
        elif not corroborated:
            decision, resp = "DENY", "HELD_FOR_OPERATOR"
        else:
            decision, resp = "DENY", "AWAITING_SUSTAINED_SCORE"
        self._audit("svc:predictor", "CORE_FAILOVER_DECISION", f"core/{self.core_active}", decision,
                    ["PREDICTED_FAILURE"] + ([] if corroborated else ["UNCORROBORATED"]), resp,
                    role="SYSTEM", device="TPM-SIM-CORE")
        if decision == "ALLOW":
            self._start_core_failover(f"PREDICTED_FAILURE score={score} corroborated_by={corroborated}")
        elif not corroborated and not self._caution_raised:
            self._caution_raised = True
            self.raise_alert("CAUTION", f"Predicted failure score {score} on {self.core_active} "
                                        "is not corroborated", action="FAIL_OVER_NOW")

    def operator_failover(self, principal: str = "sup.okafor") -> None:
        """The single-action "Fail over now" control on the Caution alert (FR-4.2)."""
        self._audit(principal, "CORE_FAILOVER_DECISION", f"core/{self.core_active}", "ALLOW",
                    [], "OPERATOR_FAIL_OVER_NOW", role="ATC_SHIFT_SUPERVISOR")
        self._start_core_failover("OPERATOR_FAIL_OVER_NOW")

    def raise_core_metric(self, core: str | None, metric: str, value: float) -> None:
        core = core or self.core_active
        if value >= CORE_METRIC_ALARMS.get(metric, float("inf")):
            self.core_alarms[core].add(metric)
        else:
            self.core_alarms[core].discard(metric)
        self.log.emit(self.now, core, "core_metric", metric=metric, value=value)

    def fail_core_node(self, core: str | None = None) -> None:
        core = core or self.core_active
        self.core_nodes[core] -= 1
        if self._node_lost_since[core] is None:
            self._node_lost_since[core] = self.now
        self.log.emit(self.now, core, "consensus_node_down", nodes_up=self.core_nodes[core])

    def restore_core_node(self, core: str | None = None) -> None:
        core = core or self.core_active
        self.core_nodes[core] = min(3, self.core_nodes[core] + 1)
        if self.core_nodes[core] == 3:
            self._node_lost_since[core] = None
        self.log.emit(self.now, core, "consensus_node_up", nodes_up=self.core_nodes[core])

    def set_commit_latency(self, core: str | None, ms: float) -> None:
        core = core or self.core_active
        self.commit_latency_ms[core] = ms

    def _core_monitor(self) -> None:
        """Section 4.3 degraded core: a consensus node lost > 5 s, or commit latency > 50 ms for 10 s."""
        cf = self.cfg["core_failover"]
        c = self.core_active
        if self.commit_latency_ms[c] > cf["degraded_commit_latency_ms"]:
            if self._commit_over_since[c] is None:
                self._commit_over_since[c] = self.now
        else:
            self._commit_over_since[c] = None
        cause = None
        lost = self._node_lost_since[c]
        if lost is not None and self.now - lost > cf["degraded_node_loss_ms"]:
            cause = "CONSENSUS_NODE_LOST"
        over = self._commit_over_since[c]
        if over is not None and self.now - over >= cf["degraded_commit_window_ms"]:
            cause = cause or "COMMIT_LATENCY"
        if cause and self.core_status[c] != DEGRADED:
            self.core_status[c] = DEGRADED
            self.log.emit(self.now, c, "core_degraded", cause=cause)
            self._start_core_failover(f"CORE_DEGRADED {cause}")

    def remove_raft_members(self, names: list[str]) -> None:
        for n in names:
            self.raft_members[n] = 0
        if sum(self.raft_members.values()) < 2:
            self.raise_alert("P1", "Core state store lost quorum")

    def _start_core_failover(self, cause: str) -> None:
        if self._core_failover_pending:
            return
        self._core_failover_pending = True
        self._pred_run = []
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

    def core_failback(self, principal: str = "sup.okafor",
                      role: str = "ATC_SHIFT_SUPERVISOR") -> bool:
        """Controlled return of traffic to the restored core; only a shift supervisor may ask,
        and it is refused until the restored core has resynced (CORE-5)."""
        target = self.core_standby
        if role != "ATC_SHIFT_SUPERVISOR":
            self.log.emit(self.now, self.core_active, "failback_refused", reason="NOT_SUPERVISOR",
                          by=principal)
            return False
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
        """Revocation reaches the core immediately and is pushed to connected edges ahead of
        telemetry. An isolated edge cannot receive it until it reconnects."""
        self.revoked_at_core.add(principal)
        self.sessions.discard(principal)
        reachable = self.wan_ok and self.edge_status != ISOLATED
        self.log.emit(self.now, "core", "credential_revoked", principal=principal, edge_reachable=reachable)
        if reachable:
            def push() -> None:
                if self.wan_ok and self.edge_status != ISOLATED:
                    self._apply_edge_revocation(principal)
            self.schedule(self.rng.randint(50, 400), push)

    # ------------------------------------------------------------------ 4.5 dual edge loss (DD-04)
    def _site_lost(self) -> None:
        if self.coverage != "LIVE":
            return
        self.coverage = "LOST"
        self.log.emit(self.now, self.region, "site_lost")
        if self.neighbor_available:
            self.schedule(self.rng.randint(300, 1200), self._rehome)
        else:
            self.schedule(self.rng.randint(100, 600), self._declare_no_coverage)

    def _rehome(self) -> None:
        if not self.neighbor_available:
            self._declare_no_coverage()
            return
        self.rehomed_to = self.neighbor
        self.coverage = "REHOMED"
        self.log.emit(self.now, self.neighbor, "sensors_rehomed", site=self.region, neighbor=self.neighbor)

    def _declare_no_coverage(self) -> None:
        self.coverage = "NO_COVERAGE"
        self.log.emit(self.now, "core", "coverage_gap", sector=self.region, consoles="ALL",
                      stale_tracks=self.tracks)
        self.raise_alert("WARNING", f"NO COVERAGE: sector {self.region}; last-known tracks shown stale")

    def tracks_shown_live(self) -> int:
        """Tracks the consoles present as live for this site's sector."""
        return 0 if self.coverage == "NO_COVERAGE" else self.tracks

    def fill_disk(self, used_pct: float) -> None:
        self.disk_used_pct = min(100.0, used_pct)
