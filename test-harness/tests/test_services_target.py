"""F-5: the real Rust services plug into the same `Target` interface as the simulator.

These checks need the services built with the test-only `harness` feature:

    cargo build --workspace --features nexus-edge/harness,nexus-core/harness

Without those binaries they are skipped (the simulator run in CI does not build Rust).
"""
from __future__ import annotations

import subprocess

import pytest

from nexus_harness.services import SERVICES, ServicesTarget
from nexus_harness.target import Target, Unsupported


@pytest.fixture
def svc():
    try:
        t = ServicesTarget()
    except Unsupported as exc:
        pytest.skip(f"services not built for the harness: {exc}")
    yield t
    t.close()


def test_services_target_is_a_target(svc):
    assert isinstance(svc, Target)
    assert svc.kind == "services"


def test_every_service_answers_hello_with_the_shared_schemas(svc):
    for name in SERVICES:
        info = svc.info[name]
        assert info["service"] == name
        assert "clock" in info["capabilities"]
        # aero.reference.v1 (R-1) is embedded too: the core imports it (R-2) and edges hold it (R-3).
        # system.health.v2 added by N-10.
        # telemetry.track.v3 added by FD-1. release.manifest.v1 added by RL-1 (the core imports releases, RL-2).
        assert info["schemas"] == ["telemetry.track.v1", "telemetry.track.v2", "telemetry.track.v3", "system.health.v1",
                                   "system.health.v2", "security.audit.v1", "aero.reference.v1", "release.manifest.v1"]


def test_clock_is_real_time_and_moves_forward(svc):
    start = svc.now
    svc.wait(50)
    assert svc.now - start >= 50


def test_missing_capability_is_a_named_skip_not_a_pass(svc):
    # N-7/N-8: the N+1 pair runs only when a test starts it (cluster=True), and no service
    # fails the core over yet, so the harness must say so rather than pass.
    with pytest.raises(Unsupported, match="cluster_roles on nexus-edge"):
        _ = svc.vip_owner
    with pytest.raises(Unsupported, match="cluster_roles on nexus-edge"):
        svc.power_off("edge-us-sw-04a")
    with pytest.raises(Unsupported, match="cluster_roles on nexus-edge"):
        svc.restart_services("edge-us-sw-04a")
    with pytest.raises(Unsupported, match="core outage"):
        svc.core_outage()


def test_edge_islands_through_its_own_monitor(svc):
    # E-4: the fault goes in through the control channel; the decision is the service's own.
    assert svc.edge_status == "HEALTHY"
    t0 = svc.now
    svc.cut_backhaul()
    svc.wait(300)
    iso = svc.first_status("ISOLATED", after=t0)
    assert iso is not None and iso.data["cause"] == "WAN_SEVERED"
    assert svc.edge_status == "ISOLATED"
    svc.restore_backhaul()
    svc.wait(400)
    assert svc.edge_status == "HEALTHY"


def test_silent_link_probe_islands_the_edge(svc):
    # Product Owner failure case 1: if the monitor itself goes quiet, fail closed.
    t0 = svc.now
    svc.pause_link_probe()
    svc.wait(300)
    iso = svc.first_status("ISOLATED", after=t0)
    assert iso is not None and iso.data["cause"] == "MONITOR_SILENT"
    assert iso.t_ms - t0 <= 100


def test_service_refuses_bad_fault_values(svc):
    from nexus_harness.services import ServiceError

    with pytest.raises(ServiceError, match="pct must be 0-100"):
        svc.set_loss(150)


def test_long_real_time_wait_is_a_named_skip(svc):
    # An 8-hour soak cannot run against real time in CI; it belongs on staging.
    with pytest.raises(Unsupported, match="real-time wait of 28800000 ms"):
        svc.wait(8 * 3600 * 1000)


def test_service_itself_refuses_an_overlong_wait(svc):
    from nexus_harness.services import ServiceError
    with pytest.raises(ServiceError, match="exceeds limit"):
        svc.services["nexus-edge"].call("wait", ms=10 * 60 * 1000)


def test_services_stop_when_the_target_closes(svc):
    procs = [ch.proc for ch in svc.services.values()]
    svc.close()
    assert all(p.poll() is not None for p in procs)


def test_production_build_refuses_the_harness_channel(svc, tmp_path):
    """Fail closed: a build without the `harness` feature must refuse `--harness`."""
    import os
    prod_dir = os.environ.get("NEXUS_PROD_BIN_DIR")
    if not prod_dir:
        pytest.skip("set NEXUS_PROD_BIN_DIR to a normal (non-harness) build to run this check")
    for name in SERVICES:
        r = subprocess.run([f"{prod_dir}/{name}", "--harness"], capture_output=True, text=True, timeout=10)
        assert r.returncode == 2, (name, r.returncode)
        assert "not available in this build" in r.stderr


def test_edge_sessions_go_read_only_on_islanding(svc):
    # A-3: sessions open from core tokens; islanding drops control, never sight.
    assert svc.edge_login("op.alvarez") == "ALLOW"
    assert svc.edge_login("op.remote", local=False) == "ALLOW"
    assert svc.edge_control("op.alvarez") == "ALLOW"
    t0 = svc.now
    svc.cut_backhaul()
    svc.wait(300)
    ro = svc.log.first("sessions_read_only", after=t0)
    assert ro is not None and ro.t_ms - t0 <= 100, ro
    assert ro.data["read_only"] == ["op.alvarez"] and ro.data["ended"] == ["op.remote"]
    assert svc.edge_session_mode("op.alvarez") == "READ_ONLY"
    assert svc.edge_session_mode("op.remote") is None
    assert svc.edge_control("op.alvarez") == "DENY"
    audit = svc.log.select("audit")[-1].data["payload"]
    assert audit["threat_indicators"] == ["SESSION_READ_ONLY"]


def test_isolated_edge_refuses_every_sign_in(svc):
    svc.cut_backhaul()
    svc.wait(100)
    assert svc.edge_login("op.alvarez") == "DENY"
    assert svc.log.select("audit")[-1].data["payload"]["threat_indicators"] == ["NO_CACHED_LOGIN"]
    assert svc.edge_login("op.remote", local=False) == "DENY"


def test_rejoining_restores_no_control_until_a_new_sign_in(svc):
    # A-8 (#35): control comes back only with a new sign-in at the core.
    assert svc.edge_login("op.alvarez") == "ALLOW"
    svc.cut_backhaul()
    svc.wait(100)
    svc.restore_backhaul()
    svc.wait(400)
    assert svc.edge_status == "HEALTHY"
    assert svc.edge_session_mode("op.alvarez") == "READ_ONLY"
    assert svc.edge_control("op.alvarez") == "DENY"
    # A-8: a new sign-in at the core restores control; the audit says so.
    assert svc.edge_login("op.alvarez") == "ALLOW"
    assert svc.log.select("audit")[-1].data["payload"]["action"] == "SESSION_REAUTHENTICATED"
    assert svc.edge_session_mode("op.alvarez") == "CONTROL"
    assert svc.edge_control("op.alvarez") == "ALLOW"


def test_every_access_event_is_in_the_security_log(svc):
    # A-9 (#155): sign-ins, refusals, mode changes, session ends and control attempts all go
    # into the hash-chained log, with signed checkpoints on islanding and reconnect.
    svc.edge_login("op.alvarez")
    svc.edge_login("op.remote", local=False)
    svc.edge_control("op.alvarez")
    svc.cut_backhaul()
    svc.wait(200)
    svc.edge_login("op.late")                       # refused while isolated
    svc.edge_control("op.alvarez")                  # refused: read-only
    svc.restore_backhaul()
    svc.wait(400)
    svc.wait(10)
    audits = svc.log.select("audit")
    log = svc.security_log()
    assert log["verified"], log
    assert log["write_failures"] == 0
    assert log["records"] == len(audits) >= 7, (log, len(audits))
    assert log["checkpoints"] >= 2                   # islanding and reconnect

def test_read_only_never_slows_the_display(svc):
    # A-4 (#26): with 200 sessions going read-only or ending at the cut, the console keeps
    # getting frames at >= 10 Hz (the feed runs at 20 Hz on its own thread and lock).
    for i in range(200):
        assert svc.edge_login(f"op.{i:03d}", local=i % 2 == 0) == "ALLOW"
    t0 = svc.now
    svc.wait(1000)
    before = svc.display_rate_hz(t0, t0 + 1000)
    t_cut = svc.now
    svc.cut_backhaul()
    svc.wait(2000)
    ro = svc.log.first("sessions_read_only", after=t_cut)
    assert ro is not None and len(ro.data["read_only"]) == 100 and len(ro.data["ended"]) == 100
    during = svc.display_rate_hz(t_cut, t_cut + 2000)
    for i in range(0, 200, 2):
        assert svc.edge_control(f"op.{i:03d}") == "DENY"        # control stops...
    after = svc.display_rate_hz(t_cut + 2000, svc.now)
    assert before >= 10 and during >= 10, (before, during)    # ...seeing never does
    assert during >= 0.9 * before, (before, during)
    assert after >= 10 or svc.now - (t_cut + 2000) < 200, after
