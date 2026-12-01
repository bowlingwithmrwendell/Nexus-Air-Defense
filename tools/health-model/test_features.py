"""PM-5: the fast (windowed) and the plain feature code agree, so the spec is one thing."""
import json
import subprocess
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).parent))
from features import NAMES, W15, features_all, features_at, series  # noqa: E402


def msg(cpu, thermal=50.0, hsm=True, status="HEALTHY", lat=12.0):
    return {"status": status, "metrics": {"cpu_utilization_pct": cpu, "memory_utilization_pct": 40.0,
            "thermal_c": thermal, "backhaul_latency_ms": lat, "packet_loss_pct": 0.1,
            "hsm_attestation_valid": hsm}}


def test_both_feature_paths_agree():
    rng = np.random.default_rng(1)
    msgs = [msg(float(rng.uniform(10, 90)), thermal=float(rng.uniform(30, 90)),
                hsm=bool(rng.uniform() > 0.1), lat=float(rng.uniform(5, 300)),
                status="DEGRADED" if rng.uniform() < 0.3 else "HEALTHY") for _ in range(150)]
    cols = series(msgs)
    idx, x = features_all(cols)
    assert x.shape == (150 - W15 + 1, len(NAMES))
    for row, i in enumerate(idx):
        assert np.allclose(x[row], features_at(cols, i))


def test_slope_is_units_per_minute():
    msgs = [msg(10.0 + 0.5 * k) for k in range(W15)]  # +0.5 per 10 s = +3 per minute
    _, x = features_all(series(msgs))
    assert abs(x[0][NAMES.index("cpu_slope_15m")] - 3.0) < 1e-9


def test_no_thermal_sensor_gives_zero_thermal_features():
    _, x = features_all(series([msg(30.0, thermal=None) for _ in range(W15)]))
    for n in NAMES:
        if n.startswith("thermal_") or n == "has_thermal":
            assert x[0][NAMES.index(n)] == 0.0


def test_too_little_history_gives_no_features():
    idx, x = features_all(series([msg(30.0) for _ in range(W15 - 1)]))
    assert len(idx) == 0 and x.shape[0] == 0
