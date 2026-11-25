"""A-9b (#169): the edge writes its security log to the append-only stream on the bus.

A real JetStream server runs for each test (throwaway passwords; the edge connects as a
`writer` that may not delete, purge or change streams, as in ADR-004). The edge is the real
service in a harness build; the harness only starts, stops and restarts processes.

| Acceptance criterion | Test |
|---|---|
| every access event appended in order, with its chain link | `test_every_access_event_is_in_the_stream_in_order` |
| after a restart the chain continues from the stream | `test_a_restarted_edge_continues_the_chain_from_the_stream` |
| stream unwritable: no new control + alert, display unaffected | `test_stream_down_refuses_control_and_keeps_the_display` |
| whole log verifies from the stream; a log that does not check out is not continued | all three, and `test_an_edge_with_the_wrong_key_refuses_to_continue_the_log` |

Edits and deletes being refused by the stream itself (deny flags, writer permissions) is
proven by `crates/worm-log/tests/stream.rs` against the same stream configuration.
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest

from nexus_harness.services import ServiceError, ServicesTarget
from nexus_harness.target import Unsupported

OP = "op.alvarez"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Nats:
    """A local JetStream server that can be stopped and started again on the same store."""

    def __init__(self, directory: Path, required: bool) -> None:
        binary = os.environ.get("NATS_SERVER") or shutil.which("nats-server")
        if not binary:
            if required:
                pytest.fail("CI must run the A-9b stream tests: nats-server not found")
            pytest.skip("nats-server not installed")
        self.binary = binary
        self.port = _free_port()
        self.conf = directory / "a9b.conf"
        self.conf.write_text(
            f"listen: 127.0.0.1:{self.port}\n"
            f'jetstream {{ store_dir: "{directory / "js"}" }}\n'
            "accounts { AUDIT: { jetstream: enabled, users: [\n"
            '  { user: writer, password: w, permissions: { publish: { allow: [">"], deny: '
            '["$JS.API.STREAM.DELETE.>", "$JS.API.STREAM.PURGE.>", "$JS.API.STREAM.MSG.DELETE.>", '
            '"$JS.API.STREAM.UPDATE.>"] } } }\n'
            "] } }\n"
        )
        self.proc: subprocess.Popen | None = None
        self.start()

    def start(self) -> None:
        self.proc = subprocess.Popen([self.binary, "-c", str(self.conf)],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 10
        while True:
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.2).close()
                return
            except OSError:
                assert time.monotonic() < deadline, "nats-server did not start"
                time.sleep(0.02)

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()

    def edge_env(self, node_key: str) -> dict[str, str]:
        return {"NEXUS_EDGE_LOG_NATS": f"127.0.0.1:{self.port}", "NEXUS_EDGE_LOG_USER": "writer",
                "NEXUS_EDGE_LOG_PASS": "w", "NEXUS_EDGE_NODE_KEY": node_key}


@pytest.fixture
def nats(tmp_path, request):
    # Required in CI's services run (rust-ci installs nats-server); a skip anywhere else.
    required = bool(os.environ.get("CI")) and request.config.getoption("--target") == "services"
    n = Nats(tmp_path, required)
    yield n
    n.stop()


@pytest.fixture
def node_key() -> str:
    """A throwaway checkpoint key for this run, so a restarted edge signs with the same key."""
    return os.urandom(32).hex()


@pytest.fixture
def svc(nats, node_key):
    try:
        t = ServicesTarget(edge_env=nats.edge_env(node_key))
    except Unsupported as exc:
        pytest.skip(f"services not built for the harness: {exc}")
    yield t
    t.close()


def audits(svc) -> int:
    return len(svc.log.select("audit"))


def wait_for(svc, kind: str, ms: int = 10_000):
    for _ in range(ms // 100):
        svc.wait(100)
        e = svc.log.first(kind)
        if e is not None:
            return e
    return None


def test_every_access_event_is_in_the_stream_in_order(svc):
    assert svc.edge_login(OP) == "ALLOW"
    assert svc.edge_login("op.remote", local=False) == "ALLOW"
    assert svc.edge_control(OP) == "ALLOW"
    svc.cut_backhaul()
    svc.wait(300)
    svc.edge_login("op.late")                        # refused while isolated
    svc.restore_backhaul()
    svc.wait(400)
    log = svc.security_log()
    assert log["source"] == "stream", log
    assert log["verified"], log
    assert log["records"] == audits(svc) and log["pending"] == 0 and log["write_failures"] == 0, log
    assert log["checkpoints"] >= 2, "no signed checkpoint on islanding and reconnect"


def test_a_restarted_edge_continues_the_chain_from_the_stream(svc):
    svc.edge_login(OP)
    svc.edge_control(OP)
    before = svc.security_log()
    assert before["verified"] and before["records"] == audits(svc), before

    svc.restart_edge()
    assert svc.edge_login(OP) == "ALLOW"
    after = svc.security_log()
    assert after["verified"], after
    assert after["records"] == before["records"] + audits(svc), (before, after, audits(svc))


def test_an_edge_with_the_wrong_key_refuses_to_continue_the_log(svc, nats):
    svc.edge_login(OP)
    svc.cut_backhaul()
    svc.wait(300)                                    # a signed checkpoint is now in the stream
    assert svc.security_log()["checkpoints"] >= 1
    with pytest.raises(ServiceError, match="does not check out"):
        svc.restart_edge(nats.edge_env(os.urandom(32).hex()))


def test_stream_down_refuses_control_and_keeps_the_display(svc, nats):
    assert svc.edge_login(OP) == "ALLOW"
    assert svc.edge_control(OP) == "ALLOW"

    nats.stop()
    t0 = svc.now
    svc.edge_control(OP)                             # this record cannot be written
    down = wait_for(svc, "security_log_down", 2000)
    assert down is not None, "the edge did not notice the log was unwritable"
    alert = svc.log.first("alert", after=t0, where=lambda e: "security log unavailable" in e.data["message"])
    assert alert is not None and alert.data["level"] == "WARNING"
    refused = svc.edge_control(OP)
    assert refused == "DENY"
    assert svc.log.select("audit")[-1].data["payload"]["threat_indicators"] == ["AUDIT_LOG_UNAVAILABLE"]
    assert svc.edge_session_mode(OP) == "CONTROL", "a log failure changed the session"
    t1 = svc.now
    svc.wait(1000)
    assert svc.display_rate_hz(t1, svc.now) >= 10, "the display slowed while the log was down"

    nats.start()
    restored = wait_for(svc, "security_log_restored", 15_000)
    assert restored is not None, "control never came back after the log recovered"
    assert svc.edge_control(OP) == "ALLOW"
    log = svc.security_log()
    assert log["verified"] and log["pending"] == 0, log
    assert log["records"] == audits(svc), (log, audits(svc))
