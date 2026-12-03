"""`Target` implementation backed by the reference simulator."""
from __future__ import annotations

from typing import Any

from ..target import Target
from .security import CA_NAME
from .simulator import Simulator


class SimTarget(Target):
    kind = "sim"

    def __init__(self, seed: int = 0, tracks: int | None = None, warmup_ms: int = 1000) -> None:
        self.sim = Simulator(seed=seed, tracks=tracks)
        self.log = self.sim.log
        self.sim.advance(warmup_ms)

    def _node(self, name: str):
        s = self.sim
        return s.edge_a if s.edge_a.name == name else s.edge_b

    # clock
    @property
    def now(self) -> int: return self.sim.now
    def wait(self, ms: int, step: int = 10) -> None: self.sim.advance(ms, step=step)

    # edge
    @property
    def primary(self) -> str: return self.sim.vip_owner.name
    @property
    def standby(self) -> str: return self.sim.standby().name
    @property
    def vip_owner(self) -> str: return self.sim.vip_owner.name
    @property
    def edge_status(self) -> str: return self.sim.edge_status
    def role(self, node: str) -> str: return self._node(node).role
    def cut_backhaul(self) -> None: self.sim.backhaul.up = False
    def restore_backhaul(self) -> None: self.sim.backhaul.up = True
    def set_loss(self, pct: float) -> None: self.sim.backhaul.loss_pct = pct
    def set_latency(self, ms: int) -> None: self.sim.backhaul.latency_ms = ms
    def last_heartbeat_ms(self) -> int: return self.sim._last_hb
    def suppress_heartbeats(self, node: str) -> None: self._node(node).heartbeats_enabled = False
    def resume_heartbeats(self, node: str) -> None: self._node(node).heartbeats_enabled = True
    def drop_heartbeats(self, node: str, n: int) -> None: self._node(node).drop_next_heartbeats = n
    def power_off(self, node: str) -> None: self._node(node).powered = False
    def fail_attestation(self, node: str) -> None: self.sim.fail_attestation(self._node(node))
    def restore_attestation(self, node: str) -> None: self._node(node).attestation_valid = True
    def degrade(self, node: str) -> None: self._node(node).degraded = True
    def restart_services(self, node: str) -> bool: return self.sim.restart_services(self._node(node))
    def readmit(self, node: str) -> bool: return self.sim.readmit(self._node(node))

    # telemetry
    @property
    def tracks(self) -> int: return self.sim.tracks
    def track_ids(self) -> set[str]: return set(self.sim.track_ids)
    def telemetry_check(self) -> dict[str, Any]:
        return self.sim.core_received.check_contiguous(self.sim.seq)
    def update_rate_hz(self, from_s: int, to_s: int) -> float: return self.sim.update_rate_hz(from_s, to_s)
    def buffered_events(self) -> int: return self.sim.buffer.total()
    def unreplicated_events(self) -> int: return self.sim.seq - self.sim.core_received.total()
    def dropped_events(self) -> int: return self.sim.dropped_events

    # identity
    def edge_login(self, principal: str, local: bool = True) -> str: return self.sim.edge_login(principal, local)
    def edge_session_mode(self, principal: str) -> str | None: return self.sim.edge_session_mode(principal)
    def edge_control(self, principal: str, action: str = "TRACK_OVERRIDE") -> str:
        return self.sim.edge_control(principal, action)
    def edge_control_grant(self, principal: str, hw_token: bool, cosigner: str | None,
                           cosigner_hw_token: bool = True, minutes: int = 15) -> str:
        return self.sim.edge_control_grant(principal, hw_token, cosigner, cosigner_hw_token, minutes)
    def core_login(self, principal: str) -> str: return self.sim.core_login(principal)
    def session_active(self, principal: str) -> bool: return self.sim.session_active(principal)
    def revoke_at_core(self, principal: str) -> None: self.sim.revoke_at_core(principal)
    def directory_outage(self) -> None: self.sim.directory_outage()

    # core
    @property
    def active_core(self) -> str: return self.sim.core_active
    def core_outage(self, core: str | None = None) -> None: self.sim.core_outage(core)
    def core_restore(self, core: str) -> None: self.sim.core_restore(core)
    def core_failback(self, principal: str = "sup.okafor",
                      role: str = "ATC_SHIFT_SUPERVISOR") -> bool:
        return self.sim.core_failback(principal, role)
    def inject_predicted_score(self, score: float) -> None: self.sim.inject_predicted_score(score)
    def operator_failover(self, principal: str = "sup.okafor") -> None: self.sim.operator_failover(principal)
    def raise_core_metric(self, core: str | None, metric: str, value: float) -> None:
        self.sim.raise_core_metric(core, metric, value)
    def fail_core_node(self, core: str | None = None) -> None: self.sim.fail_core_node(core)
    def restore_core_node(self, core: str | None = None) -> None: self.sim.restore_core_node(core)
    def set_commit_latency(self, core: str | None, ms: float) -> None: self.sim.set_commit_latency(core, ms)
    def remove_raft_members(self, names: list[str]) -> None: self.sim.remove_raft_members(names)
    def core_write(self, n: int = 1) -> int: return self.sim.core_write(n)
    def lost_acknowledged_writes(self) -> int:
        store = self.sim.core_store[self.sim.core_active]
        return sum(1 for w in self.sim.acked_writes if w not in store)
    def sessions_on(self) -> str: return self.sim.sessions_on

    # dual edge loss
    def set_neighbor_available(self, available: bool) -> None: self.sim.neighbor_available = available
    def sector_coverage(self) -> str: return self.sim.coverage
    def tracks_shown_live(self) -> int: return self.sim.tracks_shown_live()

    # security
    def issue_cert(self, subject: str, valid_ms: int = 86_400_000, issuer: str | None = None) -> Any:
        return self.sim.sec.issue_cert(subject, valid_ms, issuer or CA_NAME)
    def connect(self, cert: Any) -> bool: return self.sim.sec.connect(cert)
    def issue_token(self, principal: str) -> str: return self.sim.sec.issue_token(principal)
    def request(self, token: str, posture_ok: bool = True, service: str = "track-api") -> str:
        return self.sim.sec.request(token, posture_ok, service)
    def run_binary(self, host: str, signed: bool) -> bool: return self.sim.sec.run_binary(host, signed)
    def probe(self, src: str, dst: str) -> bool: return self.sim.sec.probe(src, dst)
    def hosts(self) -> list[str]: return self.sim.sec.hosts
    def snapshot(self, host: str) -> dict[str, Any] | None: return self.sim.sec.snapshots.get(host)
    def audit_log(self) -> list[dict[str, Any]]: return self.sim.sec.worm.entries()
    def audit_log_edit(self, index: int) -> bool: return self.sim.sec.worm.try_edit(index, {})
    def audit_log_verified(self) -> bool: return self.sim.sec.worm.verify()

    # storage / alerting
    def fill_disk(self, used_pct: float) -> None: self.sim.fill_disk(used_pct)
    def stop_alert_service(self) -> None: self.sim.alert_service_up = False

    # ---- edge clock (TC-G-03)
    def stop_time_sync(self) -> None: self.sim.stop_time_sync()
    def drift_clock(self, ms: int) -> None: self.sim.drift_clock(ms)
    def clock_status(self) -> dict[str, Any]: return self.sim.clock_status()
