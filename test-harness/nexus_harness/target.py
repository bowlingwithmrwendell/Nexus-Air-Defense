"""The system under test, behind one interface.

Tests only talk to a `Target`. Two implementations exist:

* `SimTarget`     - the reference simulator (virtual clock; runs anywhere, in CI).
* `StagingTarget` - the air-gapped staging environment (real clock; SSH + event stream).

Anything a target cannot do raises `NotImplementedError` with the missing capability named;
the test runner reports that test as skipped with that reason instead of failing it.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from .events import Event, EventLog


class Unsupported(NotImplementedError):
    """This target lacks a capability the test needs (reported as a skip, not a failure)."""


class Target(ABC):
    kind: str = "abstract"
    log: EventLog

    # ---- clock ------------------------------------------------------------------------
    @property
    @abstractmethod
    def now(self) -> int: ...

    @abstractmethod
    def wait(self, ms: int, step: int = 10) -> None: ...

    def first_status(self, status: str, after: int) -> Event | None:
        return self.log.first("status", after=after, where=lambda e: e.data["status"] == status)

    # ---- edge cluster (4.1 / 4.2) -------------------------------------------------------
    @property
    @abstractmethod
    def primary(self) -> str: ...
    @property
    @abstractmethod
    def standby(self) -> str: ...
    @property
    @abstractmethod
    def vip_owner(self) -> str: ...
    @property
    @abstractmethod
    def edge_status(self) -> str: ...

    def role(self, node: str) -> str: raise Unsupported("node role query")
    def cut_backhaul(self) -> None: raise Unsupported("backhaul cut")
    def restore_backhaul(self) -> None: raise Unsupported("backhaul restore")
    def set_loss(self, pct: float) -> None: raise Unsupported("packet-loss injection")
    def set_latency(self, ms: int) -> None: raise Unsupported("latency injection")
    def last_heartbeat_ms(self) -> int: raise Unsupported("heartbeat timing")
    def suppress_heartbeats(self, node: str) -> None: raise Unsupported("heartbeat suppression")
    def resume_heartbeats(self, node: str) -> None: raise Unsupported("heartbeat resume")
    def drop_heartbeats(self, node: str, n: int) -> None: raise Unsupported("drop N heartbeats")
    def power_off(self, node: str) -> None: raise Unsupported("BMC power control")
    def fail_attestation(self, node: str) -> None: raise Unsupported("HSM attestation fault")
    def restore_attestation(self, node: str) -> None: raise Unsupported("HSM attestation restore")
    def degrade(self, node: str) -> None: raise Unsupported("force node DEGRADED")
    def restart_services(self, node: str) -> bool: raise Unsupported("service restart")
    def readmit(self, node: str) -> bool: raise Unsupported("node re-admission")

    # ---- telemetry ----------------------------------------------------------------------
    @property
    def tracks(self) -> int: raise Unsupported("track count")
    def track_ids(self) -> set[str]: raise Unsupported("track ID snapshot")
    def telemetry_check(self) -> dict[str, Any]: raise Unsupported("telemetry sequence audit")
    def update_rate_hz(self, from_s: int, to_s: int) -> float: raise Unsupported("track update rate")
    def buffered_events(self) -> int: raise Unsupported("edge buffer depth")
    def unreplicated_events(self) -> int: raise Unsupported("produced-minus-received count")
    def dropped_events(self) -> int: raise Unsupported("dropped-event counter")

    # ---- identity -----------------------------------------------------------------------
    def edge_login(self, principal: str, local: bool = True) -> str: raise Unsupported("edge login API")
    def edge_session_mode(self, principal: str) -> str | None: raise Unsupported("edge session mode query")
    def edge_control(self, principal: str, action: str = "TRACK_OVERRIDE") -> str:
        raise Unsupported("edge control action")
    def edge_control_grant(self, principal: str, hw_token: bool, cosigner: str | None,
                           cosigner_hw_token: bool = True, minutes: int = 15) -> str:
        raise Unsupported("hardware card + supervisor co-sign")
    def core_login(self, principal: str) -> str: raise Unsupported("core login API")
    def session_active(self, principal: str) -> bool: raise Unsupported("session query")
    def revoke_at_core(self, principal: str) -> None: raise Unsupported("credential revocation")
    def directory_outage(self) -> None: raise Unsupported("directory outage")

    # ---- command core (4.3) ---------------------------------------------------------------
    @property
    def active_core(self) -> str: raise Unsupported("active core query")
    def core_outage(self, core: str | None = None) -> None: raise Unsupported("core outage")
    def core_restore(self, core: str) -> None: raise Unsupported("core restore")
    def core_failback(self, principal: str = "sup.okafor",
                      role: str = "ATC_SHIFT_SUPERVISOR") -> bool:
        raise Unsupported("core failback")
    def inject_predicted_score(self, score: float) -> None: raise Unsupported("predictor score injection")
    def operator_failover(self, principal: str = "sup.okafor") -> None: raise Unsupported("'Fail over now' control")
    def raise_core_metric(self, core: str | None, metric: str, value: float) -> None:
        raise Unsupported("core metric injection")
    def fail_core_node(self, core: str | None = None) -> None: raise Unsupported("consensus node stop")
    def restore_core_node(self, core: str | None = None) -> None: raise Unsupported("consensus node start")
    def set_commit_latency(self, core: str | None, ms: float) -> None: raise Unsupported("commit latency injection")
    def remove_raft_members(self, names: list[str]) -> None: raise Unsupported("Raft membership control")
    def core_write(self, n: int = 1) -> int: raise Unsupported("acknowledged write API")
    def lost_acknowledged_writes(self) -> int: raise Unsupported("write reconciliation")
    def sessions_on(self) -> str: raise Unsupported("session location")

    # ---- dual edge loss (4.5) ---------------------------------------------------------------
    def set_neighbor_available(self, available: bool) -> None: raise Unsupported("neighbor site control")
    def sector_coverage(self) -> str: raise Unsupported("sector coverage query")
    def tracks_shown_live(self) -> int: raise Unsupported("console live-track count")

    # ---- security (4.4) -------------------------------------------------------------------
    def issue_cert(self, subject: str, valid_ms: int = 86_400_000, issuer: str | None = None) -> Any:
        raise Unsupported("test certificate issuance")
    def connect(self, cert: Any) -> bool: raise Unsupported("mTLS connect")
    def issue_token(self, principal: str) -> str: raise Unsupported("token issuance")
    def request(self, token: str, posture_ok: bool = True, service: str = "track-api") -> str:
        raise Unsupported("authenticated request")
    def run_binary(self, host: str, signed: bool) -> bool: raise Unsupported("binary execution")
    def probe(self, src: str, dst: str) -> bool: raise Unsupported("network probe")
    def hosts(self) -> list[str]: raise Unsupported("host inventory")
    def snapshot(self, host: str) -> dict[str, Any] | None: raise Unsupported("forensic snapshot query")
    def audit_log(self) -> list[dict[str, Any]]: raise Unsupported("WORM log export")
    def audit_log_edit(self, index: int) -> bool: raise Unsupported("WORM edit attempt")
    def audit_log_verified(self) -> bool: raise Unsupported("WORM integrity check")

    # ---- storage / alerting ---------------------------------------------------------------
    def fill_disk(self, used_pct: float) -> None: raise Unsupported("disk fill")

    # ---- edge clock (TC-G-03, HZ-1) ---------------------------------------------------------
    def stop_time_sync(self) -> None: raise Unsupported("PTP/NTP stop on the edge")
    def drift_clock(self, ms: int) -> None: raise Unsupported("edge clock step")
    def clock_status(self) -> dict[str, Any]: raise Unsupported("edge clock check status")
    def stop_alert_service(self) -> None: raise Unsupported("alert service stop")
