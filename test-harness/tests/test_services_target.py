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
        assert info["schemas"] == ["telemetry.track.v1", "system.health.v1", "security.audit.v1"]


def test_clock_is_real_time_and_moves_forward(svc):
    start = svc.now
    svc.wait(50)
    assert svc.now - start >= 50


def test_missing_capability_is_a_named_skip_not_a_pass(svc):
    # The edge service has no islanding yet (Feature 2), so the harness must say so.
    with pytest.raises(Unsupported, match="edge_status on nexus-edge"):
        _ = svc.edge_status
    with pytest.raises(Unsupported, match="backhaul cut"):
        svc.cut_backhaul()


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
