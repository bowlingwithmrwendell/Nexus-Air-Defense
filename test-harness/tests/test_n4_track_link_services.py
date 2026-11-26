"""N-4 (#206): signed, encrypted track messages from the real edge to the real core.

Services target only. Both services reach the key store (E-2): in CI, one SoftHSM token that the
edge and core share (ADR-008). The keys are made in the store for this run and never leave it.
The bus itself (mTLS NATS) is proven in crates/track-link/tests/link.rs; here the envelope goes
from the edge's harness channel to the core's exactly as it would come off the bus.

Synthetic traffic only (G-2 R-3): the edge's built-in scenario. The test plan has no case ID
for an invalid track message yet (the backlog's "TC-4.4-0x" is a placeholder), so these tests
carry none rather than borrow a breach-containment ID.
"""
from __future__ import annotations

import base64
import json
import time

import pytest

from nexus_harness import schemas
from nexus_harness.services import ServicesTarget
from nexus_harness.target import Unsupported


@pytest.fixture
def svc():
    try:
        t = ServicesTarget(keystore=True)
    except Unsupported as exc:
        pytest.skip(f"N-4 needs the services and the key store: {exc}")
    if "track_link" not in t.capabilities("nexus-edge") | t.capabilities("nexus-core"):
        t.close()
        pytest.skip("services built without the track link")
    try:
        # A fresh key id per test, so runs never pick up each other's keys.
        t.link_keys(key_id=f"h{time.time_ns() % 10**12}", generate=True)
        for k in range(3):
            assert t.ingest_scenario(seed=11, count=4, t_s=float(k))["refused_blocks"] == 0
        yield t
    finally:
        t.close()


def first_track(svc) -> int:
    return sorted(int(i) for i in svc.track_ids())[0]


def tamper(envelope: dict, at: int) -> dict:
    sealed = bytearray(base64.b64decode(envelope["sealed"]))
    sealed[at] ^= 0x01
    return dict(envelope, sealed=base64.b64encode(bytes(sealed)).decode())


def test_a_track_arrives_signed_and_only_the_core_can_read_it(svc):
    sealed = svc.seal_track(first_track(svc))
    env = sealed["envelope"]
    text = json.dumps(env)
    assert sealed["subject"] == "nad.track.EDGE-US-SW-04"
    for visible in ("track_id", "latitude", "EDGE-US-SW-04-T", "signature_hmac"):
        assert visible not in text, f"{visible} readable on the bus"

    got = svc.core_receive(text)
    assert got["accepted"] is True, got
    msg = got["track"]
    assert schemas.errors("telemetry.track.v2", msg) == [], "signed message is schema-valid"
    assert msg["edge_node_id"] == "EDGE-US-SW-04"
    assert len(msg["signature_hmac"]) == 96


def test_tampered_replayed_and_unknown_messages_are_refused_and_audited(svc):
    tid = first_track(svc)
    good = svc.seal_track(tid)["envelope"]
    cases = {
        "BAD_TAG": tamper(good, 20),
        "UNKNOWN_EDGE": dict(good, edge_id="EDGE-US-SW-05"),
        "UNKNOWN_KEY": dict(good, key_id="never-loaded"),
        "MALFORMED_ENVELOPE": {"hello": "core"},
    }
    results = {why: svc.core_receive(env) for why, env in cases.items()}
    assert svc.core_receive(good)["accepted"] is True
    results["REPLAYED"] = svc.core_receive(good)

    for why, r in results.items():
        assert r["accepted"] is False and r["refusal"] == why, (why, r)
        audit = r["audit"]
        assert schemas.errors("security.audit.v1", audit) == []
        assert audit["decision"] == "DENY" and audit["threat_indicators"] == [why]
        assert audit["automated_response_taken"] == "MESSAGE_DROPPED"
    counts = svc.core_track_counts()
    assert counts["accepted"] == 1
    assert sum(counts["refused"].values()) == len(results)


def test_a_new_seal_of_the_same_track_is_a_new_message(svc):
    tid = first_track(svc)
    a, b = svc.seal_track(tid)["envelope"], svc.seal_track(tid)["envelope"]
    assert a["sealed"] != b["sealed"], "fresh nonce and event_id every time"
    assert svc.core_receive(a)["accepted"] and svc.core_receive(b)["accepted"]
