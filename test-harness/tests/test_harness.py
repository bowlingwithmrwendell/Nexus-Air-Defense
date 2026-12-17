"""Checks on the harness itself: schemas, fault commands, and that a slow system really fails."""
from __future__ import annotations

import pytest

from nexus_harness import faults
from nexus_harness.events import iso_utc, uuid7
from nexus_harness.schemas import errors
from nexus_harness.sim import Simulator


def _track():
    return {
        "schema_version": "1.0.0",
        "event_id": uuid7(0, bytes(10)),
        "timestamp_utc": iso_utc(123),
        "edge_node_id": "EDGE-US-SW-04",
        "track_id": "TRK-00001",
        "classification": "UNKNOWN",
        "iff_squawk": "7600",
        "kinematics": {"latitude_deg": 32.9, "longitude_deg": -97.0, "altitude_baro_ft": 31000,
                       "altitude_geo_ft": 31150, "ground_speed_kts": 450, "heading_deg": 270,
                       "vertical_rate_fpm": 0},
        "sensor_fusion": {"source_count": 3, "confidence_score": 0.92, "covariance_matrix_3x3": [0.0] * 9},
        "signature_hmac": "ab" * 48,
    }


def test_track_schema_accepts_blueprint_example():
    assert errors("telemetry.track.v1", _track()) == []


@pytest.mark.parametrize("field,value", [
    ("classification", "ENEMY"),
    ("iff_squawk", "7800"),            # 8 is not an octal digit
    ("signature_hmac", "ab" * 32),     # SHA-256 length, not SHA-384
])
def test_track_schema_rejects_bad_values(field, value):
    bad = _track() | {field: value}
    assert errors("telemetry.track.v1", bad)


def _track_v3():
    t = _track() | {"schema_version": "3.0.0"}
    del t["iff_squawk"]
    t["iff"] = {"mode1": None, "mode2": None, "mode3a": "7600", "mode_c_fl": None,
                "mode_s_address": "F0A001", "mode4": None, "mode5": None}
    return t


def test_track_v3_accepts_a_full_iff_block_and_one_with_nothing_received():
    assert errors("telemetry.track.v3", _track_v3()) == []
    full = _track_v3()
    full["iff"] = {"mode1": "52", "mode2": "1234", "mode3a": "7600", "mode_c_fl": 310,
                   "mode_s_address": "F0A001", "mode4": "FRIENDLY",
                   "mode5": {"interrogated": True, "authenticated_id_reply": True,
                             "authenticated_data_reply": False}}
    assert errors("telemetry.track.v3", full) == []
    none = _track_v3()
    none["iff"] = {k: None for k in none["iff"]}
    assert errors("telemetry.track.v3", none) == [], "nothing received: every field null"


@pytest.mark.parametrize("field,value", [
    ("mode1", "123"),                  # Mode 1 is 2 octal digits
    ("mode2", "1280"),                 # 8 is not an octal digit
    ("mode3a", 7600),                  # a code is text, not a number
    ("mode_c_fl", 1300),               # above the Mode C range (FL1267)
    ("mode_s_address", "f0a001"),      # upper-case hex only
    ("mode4", "HOSTILE"),              # IFF never says hostile; results only
    ("mode5", {"interrogated": True}), # summary is all three flags
    ("mode5", {"interrogated": True, "authenticated_id_reply": True,
               "authenticated_data_reply": True, "mission_code": "A1"}),  # nothing beyond the summary
])
def test_track_v3_rejects_bad_iff_values(field, value):
    bad = _track_v3()
    bad["iff"] = bad["iff"] | {field: value}
    assert errors("telemetry.track.v3", bad)


def test_track_v3_needs_every_iff_field_and_nothing_else():
    missing = _track_v3()
    del missing["iff"]["mode4"]
    assert errors("telemetry.track.v3", missing), "a field left out is not null"
    extra = _track_v3()
    extra["iff"]["mode5_national_origin"] = "X"
    assert errors("telemetry.track.v3", extra), "unknown field in iff refused"
    old = _track_v3() | {"iff_squawk": "7600"}
    assert errors("telemetry.track.v3", old), "v3 has no iff_squawk"
    no_block = _track_v3()
    del no_block["iff"]
    assert errors("telemetry.track.v3", no_block)


def test_uuid7_is_version_7():
    u = uuid7(5, bytes(10))
    assert u[14] == "7" and u[19] in "89ab"


def test_fault_commands():
    assert faults.netem_loss("bh0", 6) == "tc qdisc replace dev bh0 root netem loss 6%"
    assert faults.netem_delay("bh0", 2000) == "tc qdisc replace dev bh0 root netem delay 2000ms"
    assert faults.link_down("bh0; rm -rf /") == "ip link set dev 'bh0; rm -rf /' down"
    with pytest.raises(ValueError):
        faults.netem_loss("bh0", 120)


@pytest.mark.sim_only
def test_harness_detects_slow_islanding(monkeypatch):
    """Mutation check: if islanding took 300 ms, the 4.1 timing check must catch it."""
    sim = Simulator(seed=1)
    sim.advance(1000)
    monkeypatch.setattr(sim.rng, "randint", lambda a, b: 300)
    t0 = sim.now
    sim.backhaul.up = False
    sim.advance(1000)
    iso = sim.log.first("status", after=t0, where=lambda e: e.data["status"] == "ISOLATED")
    assert iso.t_ms - t0 > 100


# ----------------------------------------------------------------- WORM integrity
@pytest.mark.sim_only
def test_worm_chain_detects_tampering():
    from nexus_harness.sim import SimTarget
    t = SimTarget()
    t.request(t.issue_token("op.chen"), posture_ok=False)
    t.run_binary(t.standby, signed=False)
    worm = t.sim.sec.worm
    assert worm.verify() and len(worm) >= 2
    body, h = worm._entries[0]
    worm._entries[0] = (body.replace("QUARANTINE", "ALLOW"), h)      # tamper behind the API
    assert not worm.verify()


# ----------------------------------------------------------------- staging adapter
class FakeRunner:
    """Records commands; serves the event collector's JSONL file for `tail`."""

    def __init__(self, lines):
        self.lines = lines
        self.calls = []

    def run(self, host, command):
        self.calls.append((host, command))
        if command.startswith("tail -n +"):
            start = int(command.split("+")[1].split()[0])
            return 0, "\n".join(self.lines[start - 1:])
        return 0, ""


SITE = {
    "ssh": {"user": "nexus-test"},
    "edge": {
        "primary": {"name": "EDGE-US-SW-04", "host": "edge04", "bmc": "bmc04", "backhaul_iface": "bh0"},
        "standby": {"name": "EDGE-US-SW-05", "host": "edge05", "bmc": "bmc05", "backhaul_iface": "bh0"},
    },
    "cores": {"CORE-REGION-1": {"host": "core1"}},
    "events": {"host": "collector", "path": "/var/log/nexus/events.jsonl"},
    "hooks": {"suppress_heartbeats": "systemctl stop nexus-heartbeat"},
}


def _health(ts, node, status):
    import json
    return json.dumps({"schema_version": "1.0.0", "timestamp_utc": ts, "node_id": node, "region": "US-SW",
                       "status": status, "metrics": {"cpu_utilization_pct": 40, "memory_utilization_pct": 50,
                       "packet_loss_pct": 0, "backhaul_latency_ms": 4, "hsm_attestation_valid": True},
                       "predicted_failure_probability_1h": 0.01})


def _staging(lines, clock):
    from nexus_harness.staging import StagingTarget
    runner = FakeRunner(lines)
    slept = []
    t = StagingTarget(SITE, runner=runner, clock=clock, sleep=lambda s: slept.append(s))
    return t, runner


def test_staging_sends_fault_commands():
    t, runner = _staging([], clock=lambda: 1_794_614_400.0)
    t.cut_backhaul()
    t.set_loss(6)
    t.suppress_heartbeats("EDGE-US-SW-04")
    t.power_off("EDGE-US-SW-04")
    assert runner.calls == [
        ("edge04", "ip link set dev bh0 down"),
        ("edge04", "tc qdisc replace dev bh0 root netem loss 6%"),
        ("edge04", "systemctl stop nexus-heartbeat"),
        ("localhost", faults.bmc_power_off("bmc04")),
    ]


def test_staging_reads_events_and_times_them():
    from datetime import datetime, timezone
    start = datetime(2026, 11, 14, 12, 0, 0, tzinfo=timezone.utc).timestamp()
    lines = [_health("2026-11-14T12:00:00.042000Z", "EDGE-US-SW-04", "ISOLATED"),
             _health("2026-11-14T12:00:01.500000Z", "EDGE-US-SW-05", "FAILOVER_ACTIVE")]
    t, _ = _staging(lines, clock=lambda: start)
    assert t.poll_events() == 2
    iso = t.first_status("ISOLATED", after=0)
    assert iso.t_ms == 42 and iso.source == "EDGE-US-SW-04"
    assert t.vip_owner == "EDGE-US-SW-05" and t.log.first("takeover").t_ms == 1500
    assert t.poll_events() == 0                                     # no line read twice


def test_staging_missing_hook_is_unsupported():
    from nexus_harness.target import Unsupported
    t, _ = _staging([], clock=lambda: 0.0)
    with pytest.raises(Unsupported, match="fail_attestation"):
        t.fail_attestation("EDGE-US-SW-04")
    with pytest.raises(Unsupported, match="telemetry sequence audit"):
        t.telemetry_check()


def test_several_tests_for_one_case_each_keep_their_evidence(monkeypatch, tmp_path):
    """SC-1: one case proved by several tests (one edge, ten edges, headroom) keeps every file."""
    import json as _json
    from nexus_harness import evidence
    monkeypatch.setattr(evidence, "EVIDENCE_DIR", tmp_path)
    paths = []
    for name, tracks in (("one_edge", 750), ("ten_edges", 7_500)):
        ev = evidence.Evidence("TC-S-01", test_name=name)
        ev.record(tracks=tracks)
        paths.append(ev.write("passed"))
    assert len(set(paths)) == 2 and all(p.exists() for p in paths)
    docs = [_json.loads(p.read_text()) for p in paths]
    assert [(d["test"], d["measurements"]["tracks"]) for d in docs] == \
        [("one_edge", 750), ("ten_edges", 7_500)]
