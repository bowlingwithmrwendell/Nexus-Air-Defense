"""N-6 (#208): chronological replay on rejoin, real edge and real core (TC-4.1-09, TC-4.1-10,
TC-S-06).

The harness carries each envelope from the edge to the core and the core's answer back, as the
bus will in production (WIRE-1). Synthetic traffic only (G-2 R-3); throwaway CI key store.
"""
from __future__ import annotations

import shutil
import tempfile
import time
from pathlib import Path

import pytest

from nexus_harness.services import ServicesTarget
from nexus_harness.target import Unsupported

SEED, COUNT = 19, 4
TICK_MS = 200


@pytest.fixture
def t():
    d = Path(tempfile.mkdtemp(prefix="nad-n6-svc-")) / "buffer"
    try:
        target = ServicesTarget(keystore=True, edge_env={
            "NAD_BUFFER_DIR": str(d), "NAD_BUFFER_TICK_MS": str(TICK_MS)})
    except Unsupported as exc:
        pytest.skip(f"N-6 needs the services and the key store: {exc}")
    if "track_buffer" not in target.capabilities("nexus-edge"):
        target.close()
        pytest.skip("edge built without the track buffer")
    try:
        target.link_keys(key_id=f"r{time.time_ns() % 10**12}", generate=True)
        target.buffer_start(generate=True)
        yield target
    finally:
        target.close()
        shutil.rmtree(d.parent, ignore_errors=True)


def feed(t, scans, step_ms=700):
    for k in scans:
        assert t.ingest_scenario(seed=SEED, count=COUNT, t_s=float(k))["refused_blocks"] == 0
        t.wait(step_ms)


def buffered_while_cut(t, scans) -> int:
    t.cut_backhaul()
    feed(t, scans)
    n = t.buffer_status()["pending"]
    assert n >= COUNT, n
    return n


def accepted(answers):
    return [a for a in answers if a.get("accepted")]


def test_replay_waits_for_the_revocation_list_then_goes_first_to_last(t):
    feed(t, range(2))
    t.core_hold_revocations(True)
    buffered_while_cut(t, range(2, 5))
    t.restore_backhaul()
    t.wait(500)
    n = t.buffer_status()["pending"]  # counted once buffering has stopped (connected)
    b = t.replay_batch()
    assert b == {"ready": False, "reason": "REVOCATIONS_PENDING", "envelopes": []}, b

    t.core_hold_revocations(False)
    t.core_push_revocations()
    before = t.core_track_counts()
    answers = t.replay_to_core(max_records=7)
    got = accepted(answers)
    assert len(got) == n and len(answers) == n, "every buffered record reached the core once"
    seqs = [a["seq"] for a in answers]
    assert seqs == sorted(seqs) and len(set(seqs)) == n, "oldest first, no repeats"
    stamps = [a["track"]["timestamp_utc"] for a in got]
    assert stamps == sorted(stamps), "the core's record is in timestamp order"
    assert len({a["track"]["event_id"] for a in got}) == n, "no duplicate events"
    assert t.core_track_counts()["accepted"] - before["accepted"] == n
    st = t.buffer_status()
    assert st["pending"] == 0 and not st["replaying"]
    done = [e.data for e in t.log.select("replay_complete")]
    assert done and done[-1]["records"] == n
    # The A-7a order shows in the log: the list was applied before replay started.
    applied = t.log.select("revocation_list_applied")
    started = t.log.select("replay_started")
    assert applied and started and applied[-1].t_ms <= started[-1].t_ms


def test_while_isolated_there_is_no_replay(t):
    feed(t, range(2))
    buffered_while_cut(t, range(2, 4))
    b = t.replay_batch()
    assert b["ready"] is False and b["reason"] == "ISOLATED"


def test_a_flapping_link_loses_nothing_and_duplicates_nothing(t):
    # TC-4.1-10: the link drops in the middle of replay, after a batch reached the core but
    # before the core's answers came back to the edge.
    feed(t, range(2))
    first = buffered_while_cut(t, range(2, 5))
    t.restore_backhaul()
    t.wait(500)
    b = t.replay_batch(max_records=5)
    assert b["ready"]
    lost_ack = [t.core_receive(e["envelope"]) for e in b["envelopes"]]
    assert all(a.get("accepted") for a in lost_ack)
    # The answers never get back: the link drops again and more is buffered.
    t.cut_backhaul()
    feed(t, range(5, 7))
    assert t.replay_batch()["reason"] == "ISOLATED"
    t.restore_backhaul()
    t.wait(500)
    total = t.buffer_status()["pending"]  # counted once buffering has stopped
    assert total > first
    answers = t.replay_to_core(max_records=6)
    # The 5 the core already had come again and are refused as replays (audited at the core);
    # everything else is accepted exactly once.
    again = [a for a in answers if a.get("refusal") == "REPLAYED"]
    assert len(again) == 5, [a.get("refusal") for a in answers if not a.get("accepted")]
    assert all(a.get("audit") for a in again), "a refused replay is audited, not skipped"
    assert len(accepted(answers)) + len(lost_ack) == total
    ids = [a["track"]["event_id"] for a in accepted(answers)] + [a["track"]["event_id"] for a in lost_ack]
    assert len(ids) == len(set(ids)) == total, "every event once at the core"
    assert t.buffer_status()["pending"] == 0


def test_an_unreadable_stored_record_is_reported_never_sent_as_if_fine(t, tmp_path):
    feed(t, range(2))
    buffered_while_cut(t, range(2, 5))
    seg = sorted(Path(t._edge_env["NAD_BUFFER_DIR"]).glob("seg-*.nadbuf"))[0]
    b = bytearray(seg.read_bytes())
    b[len(b) // 2] ^= 0xFF
    seg.write_bytes(bytes(b))
    t.restore_backhaul()
    t.wait(500)
    answers = t.replay_to_core()
    bad = t.log.select("replay_record_unreadable")
    assert bad, "the damaged record is reported"
    alerts = [e.data for e in t.log.select("alert") if "unreadable during replay" in e.data["message"]]
    assert alerts and alerts[0]["level"] == "WARNING"
    assert all(a.get("accepted") for a in answers), "nothing damaged reaches the core"


def test_replay_runs_alongside_live_tracks_within_50_ms(t):
    # TC-S-06: live tracking keeps its 50 ms budget while a backlog is replayed.
    feed(t, range(2))
    t.cut_backhaul()
    for k in range(2, 12):
        assert t.ingest_scenario(seed=SEED, count=40, t_s=float(k))["refused_blocks"] == 0
        t.wait(300)
    backlog = t.buffer_status()["pending"]
    assert backlog >= 200, backlog
    t.restore_backhaul()
    t.wait(500)
    updates = t.track_info()["updates"]
    sent = 0
    for k in range(12, 40):
        assert t.ingest_scenario(seed=SEED, count=40, t_s=float(k))["refused_blocks"] == 0
        b = t.replay_batch(max_records=25)
        for e in b["envelopes"]:
            t.core_receive(e["envelope"])
        if b["envelopes"]:
            t.replay_ack(b["envelopes"][-1]["seq"])
            sent += len(b["envelopes"])
        if not b["envelopes"]:
            break
    info = t.track_info()
    assert sent > 0 and info["updates"] > updates, "live tracking carried on during replay"
    assert info["update_max_us"] < 50_000, f"slowest live update {info['update_max_us']} µs"
