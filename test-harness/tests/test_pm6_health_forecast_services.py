"""PM-6 (FR-2.2, blueprint 4.3): the real core scores health messages with the approved model.

Services target only. Messages come from PM-5's fixtures (synthetic nodes from nexus-health-sim,
G-4). The core gets the model file and the digest on the model card through its environment.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from nexus_harness import schemas
from nexus_harness.services import ServicesTarget
from nexus_harness.target import Unsupported

MODEL_DIR = Path(__file__).resolve().parents[2] / "models" / "core-health-forecast" / "1.0.0"
APPROVED = "d78e1cd4fe2491cde39f1e6707195b8f1d5ded4b7efc54a5f5116cd87d1b81f8"


def core(digest: str) -> ServicesTarget:
    try:
        t = ServicesTarget(core_env={"NAD_HEALTH_MODEL": str(MODEL_DIR / "weights.json"),
                                     "NAD_HEALTH_MODEL_SHA256": digest})
    except Unsupported as exc:
        pytest.skip(f"services not built for the harness: {exc}")
    if "health_forecast" not in t.capabilities("nexus-core"):
        t.close()
        pytest.skip("core built without health forecasting")
    return t


def fixtures() -> list[dict]:
    return json.loads((MODEL_DIR / "fixtures.json").read_text())


def test_the_core_scores_15_minutes_of_health_exactly_as_the_model_was_trained():
    f = fixtures()[0]
    t = core(APPROVED)
    try:
        replies = [t.core_receive_health(m, know=m["node_id"] if i == 0 else None)
                   for i, m in enumerate(f["messages"])]
        assert all(r["accepted"] for r in replies)
        assert all(r["score"] is None for r in replies[:-1]), "no score before 15 min of history"
        last = replies[-1]
        assert abs(last["score"] - f["score"]) < 1e-12
        assert schemas.errors("system.health.v2", last["message"]) == []
        assert last["message"]["predicted_failure_probability_1h"] == last["score"]
        log = t.core_health_predictions()
        assert log["model"] == {"name": "core-health-forecast", "version": "1.0.0", "sha256": APPROVED}
        rec = log["entries"][-1]
        assert rec["kind"] == "failover_prediction" and rec["model_version"] == "1.0.0"
        assert rec["decision"] in ("NO_ACTION", "CAUTION_FAIL_OVER_NOW", "RECOMMEND_FAILOVER")
        assert rec["explanation"]
    finally:
        t.close()


def test_a_weight_file_that_is_not_the_approved_one_is_refused_and_nothing_is_scored():
    t = core("0" * 64)
    try:
        assert t.core_health_predictions()["model"] is None
        refused = [e for e in t.core_audit_log() if e.get("kind") == "health_model_refused"]
        assert refused and refused[0]["code"] == "MODEL_DIGEST_MISMATCH"
        f = fixtures()[0]
        for i, m in enumerate(f["messages"]):
            r = t.core_receive_health(m, know=m["node_id"] if i == 0 else None)
            assert r == {"accepted": True}, "accepted, but never scored by an unapproved model"
    finally:
        t.close()
