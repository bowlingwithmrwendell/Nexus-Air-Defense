"""PM-5: the features of the FR-2.2 health model, from a node's recent system.health.v2 messages.

This file is the specification. The core's inference (PM-6, Rust) computes the same 23 numbers
and is checked against `fixtures.json`, written by train.py from this code.

Windows, at one message every 10 s:
  last 5 min  = the 30 most recent messages
  last 15 min = the 90 most recent messages (the model gives no score with less history)

Per metric m in cpu, memory, thermal, latency, loss:
  m_mean_5m, m_max_5m, m_mean_15m, m_slope_15m (least-squares slope, units per minute)
Then: has_thermal (1 if the node reports a thermal sensor), hsm_fail_frac_15m,
degraded_frac_5m.

Missing values: a node without a thermal sensor (thermal_c null) has every thermal feature 0
and has_thermal 0. A null latency (backhaul down) counts as 0 ms for that message.
"""

import numpy as np

METRICS = [
    ("cpu", "cpu_utilization_pct"),
    ("memory", "memory_utilization_pct"),
    ("thermal", "thermal_c"),
    ("latency", "backhaul_latency_ms"),
    ("loss", "packet_loss_pct"),
]
W5, W15 = 30, 90
NAMES = [f"{n}_{k}" for n, _ in METRICS for k in ("mean_5m", "max_5m", "mean_15m", "slope_15m")] + [
    "has_thermal",
    "hsm_fail_frac_15m",
    "degraded_frac_5m",
]


def series(messages):
    """Columns from a list of system.health.v2 messages, oldest first."""
    cols = {}
    for name, key in METRICS:
        cols[name] = np.array(
            [float(m["metrics"][key]) if m["metrics"][key] is not None else 0.0 for m in messages]
        )
    cols["has_thermal"] = np.array([m["metrics"]["thermal_c"] is not None for m in messages], float)
    cols["hsm_fail"] = np.array([not m["metrics"]["hsm_attestation_valid"] for m in messages], float)
    cols["degraded"] = np.array([m["status"] == "DEGRADED" for m in messages], float)
    return cols


# Least-squares slope over a window of W15 points spaced 10 s (x in minutes, centred).
_X = (np.arange(W15) - (W15 - 1) / 2) * (10 / 60)
_XX = float((_X * _X).sum())


def features_at(cols, i):
    """The 23 features for the message at index i (needs i >= W15 - 1), as a list."""
    out = []
    for name, _ in METRICS:
        v5 = cols[name][i - W5 + 1 : i + 1]
        v15 = cols[name][i - W15 + 1 : i + 1]
        out += [v5.mean(), v5.max(), v15.mean(), float((_X * (v15 - v15.mean())).sum() / _XX)]
    out.append(cols["has_thermal"][i])
    out.append(cols["hsm_fail"][i - W15 + 1 : i + 1].mean())
    out.append(cols["degraded"][i - W5 + 1 : i + 1].mean())
    return out


def features_all(cols):
    """Features for every message with 15 min of history: (index array, matrix)."""
    n = len(cols["cpu"])
    idx = np.arange(W15 - 1, n)
    if len(idx) == 0:
        return idx, np.zeros((0, len(NAMES)))
    from numpy.lib.stride_tricks import sliding_window_view as win

    blocks = []
    for name, _ in METRICS:
        v = cols[name]
        w5 = win(v, W5)[W15 - W5 :]  # windows ending at each idx
        w15 = win(v, W15)
        m15 = w15.mean(axis=1)
        slope = ((w15 - m15[:, None]) * _X).sum(axis=1) / _XX
        blocks += [w5.mean(axis=1), w5.max(axis=1), m15, slope]
    blocks.append(cols["has_thermal"][idx])
    blocks.append(win(cols["hsm_fail"], W15).mean(axis=1))
    blocks.append(win(cols["degraded"], W5)[W15 - W5 :].mean(axis=1))
    return idx, np.column_stack(blocks)
