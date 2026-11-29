"""PM-5: trains core-health-forecast (FR-2.2) offline, from PM-4's synthetic runs only (G-4).

    cargo run --release -p nexus-health-sim --example export -- /tmp/hs-out
    python3 tools/health-model/train.py /tmp/hs-out models/core-health-forecast/1.0.0

Product Owner, 2026-11-29: logistic regression; Python with scikit-learn first, offline; the
product reads the weight file in Rust (PM-6).

Seeds (SP-3 section 3):  1–600 fit · 601–800 calibrate · 801–1000 held out, used once, to score.
The model:  p = sigmoid(w · (x − mean) / scale + b), calibrated (Platt) and folded into w and b,
so the product needs a dot product and a sigmoid, nothing else.

Writes to the output folder:
  weights.json   the model: features, mean, scale, weights, bias (its SHA-256 goes on the card)
  metrics.json   held-out results against the acceptance bar
  fixtures.json  feature vectors and scores the Rust inference (PM-6) must reproduce
Exits non-zero if the held-out results miss the bar, so a weaker model cannot be written out
as if it passed.
"""

import hashlib
import json
import sys
from pathlib import Path

import numpy as np
import sklearn
from sklearn.linear_model import LogisticRegression

sys.path.insert(0, str(Path(__file__).parent))
from features import NAMES, W15, features_all, series  # noqa: E402

THRESHOLD = 0.85
# Blueprint 4.3: above 0.85 for 3 evaluations spanning at least 30 s. At one score per 10 s
# that is 4 scores in a row (0, 10, 20, 30 s).
SUSTAIN = 4
BAR = {"precision_at_threshold": 0.90, "median_warning_min": 15.0, "calibration_error": 0.05}
FIT, CAL, HELD = range(1, 601), range(601, 801), range(801, 1001)
assert not (set(FIT) | set(CAL)) & set(HELD) and not set(FIT) & set(CAL), "seed sets overlap"


def load(path):
    runs = {}
    with open(path) as f:
        for line in f:
            r = json.loads(line)
            runs.setdefault(r["seed"], {"kind": r["kind"], "t": [], "y": [], "msg": []})
            d = runs[r["seed"]]
            d["t"].append(r["t_s"])
            d["y"].append(r["fails_within_1h"])
            d["msg"].append(r["message"])
    return runs


def matrix(runs, seeds):
    xs, ys, keys = [], [], []
    for s in seeds:
        d = runs[s]
        idx, x = features_all(series(d["msg"]))
        xs.append(x)
        ys.append(np.array(d["y"], float)[idx])
        keys += [(s, int(i)) for i in idx]
    return np.vstack(xs), np.concatenate(ys), keys


def sigmoid(z):
    return 1 / (1 + np.exp(-z))


def calibration_error(p, y, bins=10):
    edges = np.linspace(0, 1, bins + 1)
    total, err = len(p), 0.0
    for lo, hi in zip(edges[:-1], edges[1:]):
        m = (p >= lo) & (p < hi) if hi < 1 else (p >= lo) & (p <= hi)
        if m.any():
            err += m.sum() / total * abs(p[m].mean() - y[m].mean())
    return err


def warnings(runs, seeds, score):
    """Per failing run: minutes of warning before failure (0 if never warned); and how many
    runs that never fail raised a sustained alarm."""
    lead, false_alarms, never = [], 0, 0
    for s in seeds:
        d = runs[s]
        idx, x = features_all(series(d["msg"]))
        p = score(x)
        above = p > THRESHOLD
        run_len = np.convolve(above.astype(int), np.ones(SUSTAIN, int), "valid")
        hits = np.nonzero(run_len == SUSTAIN)[0]
        fails = d["kind"] not in ("healthy", "load_spike")
        if fails:
            fail_t = d["t"][-1] + 10
            if len(hits):
                first_t = d["t"][idx[hits[0] + SUSTAIN - 1]]
                lead.append((fail_t - first_t) / 60)
            else:
                lead.append(0.0)
                never += 1
        elif len(hits):
            false_alarms += 1
    return lead, false_alarms, never


def main():
    data, out = Path(sys.argv[1]), Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    runs = load(data / "development.jsonl")
    runs.update(load(data / "held_out.jsonl"))

    xf, yf, _ = matrix(runs, FIT)
    mean, scale = xf.mean(axis=0), xf.std(axis=0)
    scale[scale == 0] = 1.0
    lr = LogisticRegression(C=1.0, max_iter=5000)
    lr.fit((xf - mean) / scale, yf)
    w, b = lr.coef_[0], lr.intercept_[0]

    # Platt calibration on seeds 601–800, folded into the weights.
    xc, yc, _ = matrix(runs, CAL)
    zc = ((xc - mean) / scale) @ w + b
    platt = LogisticRegression(C=1e6, max_iter=5000).fit(zc[:, None], yc)
    a, c = platt.coef_[0][0], platt.intercept_[0]
    w, b = a * w, a * b + c

    def score(x):
        return sigmoid(((x - mean) / scale) @ w + b)

    # Held out: scored once.
    xh, yh, keys = matrix(runs, HELD)
    ph = score(xh)
    alarm = ph > THRESHOLD
    precision = float(yh[alarm].mean()) if alarm.any() else 0.0
    lead, false_alarms, never = warnings(runs, HELD, score)
    metrics = {
        "held_out_seeds": "801-1000",
        "samples": int(len(yh)),
        "threshold": THRESHOLD,
        "precision_at_threshold": round(precision, 4),
        "recall_at_threshold": round(float(alarm[yh == 1].mean()), 4),
        "median_warning_min": round(float(np.median(lead)), 1),
        "failing_runs": len(lead),
        "failing_runs_never_warned": never,
        "non_failing_runs_with_sustained_alarm": false_alarms,
        "calibration_error": round(calibration_error(ph, yh), 4),
        "bar": BAR,
    }
    metrics["meets_bar"] = bool(
        metrics["precision_at_threshold"] >= BAR["precision_at_threshold"]
        and metrics["median_warning_min"] >= BAR["median_warning_min"]
        and metrics["calibration_error"] <= BAR["calibration_error"]
    )

    weights = {
        "model": "core-health-forecast",
        "version": "1.0.0",
        "method": "logistic regression, Platt-calibrated, folded into weights",
        "features": NAMES,
        "history_messages": W15,
        "mean": [round(float(v), 9) for v in mean],
        "scale": [round(float(v), 9) for v in scale],
        "weights": [round(float(v), 9) for v in w],
        "bias": round(float(b), 9),
        "threshold": THRESHOLD,
        "trained_on": "nexus-health-sim seeds 1-600 (fit), 601-800 (calibration); synthetic only",
        "tool": f"scikit-learn {sklearn.__version__}, numpy {np.__version__}",
    }
    text = json.dumps(weights, indent=1, sort_keys=True) + "\n"
    (out / "weights.json").write_text(text)
    (out / "metrics.json").write_text(json.dumps(metrics, indent=1, sort_keys=True) + "\n")

    # Fixtures for PM-6, scored with the rounded weights exactly as the product will read them.
    rw = json.loads(text)
    rmean, rscale, rwt = (np.array(rw[k]) for k in ("mean", "scale", "weights"))
    rng = np.random.default_rng(7)
    pick = sorted(rng.choice(len(keys), 24, replace=False))
    fixtures = []
    for k in pick:
        s, i = keys[k]
        msgs = runs[s]["msg"][i - W15 + 1 : i + 1]
        x = xh[k]
        p = float(sigmoid(((x - rmean) / rscale) @ rwt + rw["bias"]))
        fixtures.append({"seed": s, "index": i, "messages": msgs,
                         "features": [float(v) for v in x], "score": p})
    (out / "fixtures.json").write_text(json.dumps(fixtures) + "\n")

    digest = hashlib.sha256(text.encode()).hexdigest()
    print(json.dumps(metrics, indent=1, sort_keys=True))
    print("weights.json sha256", digest)
    if not metrics["meets_bar"]:
        sys.exit("held-out results miss the acceptance bar")


if __name__ == "__main__":
    main()
