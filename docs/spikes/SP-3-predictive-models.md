# SP-3 — Predictive model approach (FR-2.1, FR-2.2)

**Story:** SP-3 (#316) · **Task:** #317 · **Sprint:** 7 · **Parent:** Feature 3 (#12) · **Depends on:** G-5 (#56, merged)
**Status:** Recommendation for Sprint 8 refinement · **No model is built in this spike.**

## Question

How should Nexus predict:

- **FR-2.1** where each target will be 30–300 s ahead, flagging incursion vectors into protected airspace, at the edge and the core;
- **FR-2.2** which node is about to fail, from CPU, memory, thermal and link-latency metrics, early enough to feed the failover rule (blueprint 4.3)?

It has to run **air-gapped**, use **synthetic training data only** (G-4), and pass **G-5**: model card, independent approval, one-step rollback, every failover-relevant prediction logged and explained.

## Recommendation in one line each

| | Recommended | Why |
|---|---|---|
| **FR-2.1 trajectory** | **No learned model at first.** Extrapolate each track with the IMM filter the edge already runs (N-2), with an uncertainty cone that grows with time, and test the cone against the R-4 airspace polygons. Add a learned correction later **only if** measured error at 120–300 s says it is needed. | Fully explainable, nothing to train, already validated on synthetic noise. It works on the first day with no data. |
| **FR-2.2 health** | **Logistic regression** on windowed metric features, trained offline on synthetic degradation scenarios, run as a few lines of Rust. | Its output is a probability with one contribution per input, which is exactly what G-5's `Evaluation.contributions` and the explanation need. No inference library, nothing opaque. |

## 1. Candidate methods compared

### FR-2.1 — trajectory 30–300 s

| Method | Accuracy at 300 s | Explainable to an operator | Needs training data | Runs air-gapped | Fit |
|---|---|---|---|---|---|
| **A. IMM extrapolation + growing uncertainty** (recommended start) | Good for straight and steady-turn flight; drifts when an aircraft changes intent | Yes: "on its current track it enters Class B in 140 s" | No | Yes, already in the edge | **Start here** |
| B. A + intent priors (airways, approach paths from the aerodrome register) | Better near airfields | Yes, names the airway or approach used | Small, hand-built from R-1/R-4 data | Yes | Sprint 9 candidate if A falls short near airports |
| C. A + learned residual correction (gradient-boosted trees, run through ONNX) | Best on average if the training data is realistic | Partly: per-feature contributions are possible but harder to explain | Yes, large | Yes, with a pure-Rust ONNX runtime (`tract`, MIT/Apache-2.0); adds a sizeable dependency | Only if A and B measure short |
| D. Sequence neural network (LSTM, transformer) | Potentially best | Poor; a black box for an operator | Very large | Yes, with the same runtime | **Not recommended** for a safety-relevant display at this stage (G-5 "no black box") |

### FR-2.2 — node failure within the next hour

| Method | Calibrated probability | Contributions for the explanation | Training data | Inference in the product | Fit |
|---|---|---|---|---|---|
| Thresholds and trend rules (EWMA slope past a limit) | No (a flag, not a probability) | Yes, trivially | None | Trivial | Good as the **corroborating signal** in 4.3, not as the predictor |
| **Logistic regression on windowed features** (recommended) | Yes, after calibration | Yes: coefficient × standardised feature, per input | Synthetic degradation runs | About 20 lines of Rust, no dependency | **Recommended** |
| Gradient-boosted trees | Yes, after calibration | Approximate (tree contributions) | More | ONNX runtime dependency | Upgrade path if logistic regression measures short |
| Survival model (time-to-failure) | Yes | Partly | More, with failure times | Custom | Later, if operators want "fails in about 20 min" |
| Recurrent neural network | Yes | Poor | Large | ONNX runtime | Not recommended now |

## 2. How each would work

### FR-2.1, method A

```text
 track (N-2 IMM: state + covariance, both motion models)
   └─► propagate each model 30, 60, 120, 180, 300 s ahead (no new reports)
         position = x + v·t      uncertainty grows as process noise · t³ (white-acceleration model)
   └─► combine by model weight ─► predicted point + 95% ellipse at each horizon
   └─► does any ellipse touch a Class B/C/D polygon (R-4) the track is not already inside?
         yes ─► INCURSION VECTOR: "<track> enters Class B KDFW in ~140 s (95%: 110–180 s)"
```

- Runs where the tracks are: the edge first (N-2 state is there). The core gets it later from the tracks it receives (WIRE-1).
- No training, no artifact. G-5 still applies: the method and its constants get a model card (version, limits), and changes go through the registry.
- `can_trigger_failover: false`. Incursion flags go to the operator as alerts (C-3), never to failover.

### FR-2.2, logistic regression

```text
 node metrics every 10 s (system.health.v2: cpu, memory, thermal, backhaul latency, HSM ok)
   └─► features over the last 5 and 15 min: mean, max, slope; time since last DEGRADED
   └─► p = sigmoid(w·x + b)          contribution_i = w_i · x_i (standardised)
   └─► FailoverGate (G-5, 4.3): > 0.85 three times over ≥ 30 s and corroborated ─► recommend
                                 not corroborated ─► Caution "Fail over now"
   └─► system.health.v2 `predicted_failure_probability_1h` gets p (it is null until then)
```

- Weights, feature means and scales ship as one signed JSON file. Its SHA-256 is the model card's `artifact_sha256`, and the registry runs only the approved digest.
- Inference is a dot product and a sigmoid: no inference library, nothing to audit beyond a few lines.

## 3. Training data plan (synthetic only, G-4)

| Need | Plan |
|---|---|
| **Trajectories** (to measure method A, and to train C if ever needed) | The existing seeded scenario generator (`nexus_asterix::scenario`) extended with manoeuvres: turns, climbs, speed changes, approach patterns into the R-1/R-4 airfields. Seeds 1–800 for development and 801–1000 held out. |
| **Node degradations** (FR-2.2) | A new seeded generator for `system.health.v2` series: healthy baselines plus injected failures with known onset (thermal runaway, memory leak, link degradation, HSM loss) and false alarms (load spikes that recover). Label = "fails within 60 min". Same seed split. |
| **No real data** | No real tracks, no real node telemetry, no real site names (G-2 R-3, G-4). If the Product Owner later approves real data, it is a new risk register entry and a new card version. |
| **Where training runs** | Offline, on the developer's machine or an air-gapped workstation, never in CI against real data and never in the product. A script in the repo (Python with scikit-learn, or Rust with `linfa`, MIT/Apache-2.0) produces the signed weight file. |

**Measures to agree in refinement** (proposed):

- FR-2.1: median and 95th-percentile position error at 30, 60, 120 and 300 s on held-out seeds, and incursion warning lead time with its false-alarm rate.
- FR-2.2: at the 0.85 threshold, precision ≥ 0.9 and at least 15 min median warning on held-out degradations, and calibration error under 0.05.

## 4. How it runs air-gapped

- **No network, no service, no AI API** (AI policy). Method A is code. Method FR-2.2 is code plus one signed weight file.
- Models ship **with the release**, like the aerodrome bundle: signed, checked on load, refused if the digest is not the approved one (G-5 registry).
- **Rollback** is one step to the previously active version, already in the registry (G-5). The weight file of the previous version stays on the node.
- If a learned runtime is ever needed (methods C, D), `tract` is pure Rust and needs no network. That would be a new dependency for R-6 review. **Not proposed now.**

## 5. How G-5 applies

| G-5 requirement | FR-2.1 (method A) | FR-2.2 (logistic regression) |
|---|---|---|
| Model card | Yes: purpose, "no training data (physics model)", limits (intent changes, beyond 300 s), owner, version, digest of the constants | Yes: full card with the synthetic data description |
| Independent approval, one-step rollback | Yes, via `Registry` | Yes, via `Registry` |
| Failover-relevant predictions logged | Not failover-relevant (`can_trigger_failover: false`); incursion alerts are audited as alerts | Every evaluation through `FailoverGate`: inputs, contributions, score, decision |
| Plain-language explanation | "enters Class B KDFW in ~140 s on its current track" | G-5's `explain` with the top three contributions |

## 6. Proposed stories for Sprint 8 refinement

| Story | What | Estimate (proposed) |
|---|---|---|
| PM-1 | Trajectory extrapolation 30–300 s from the IMM state, with 95% ellipses (FR-2.1), at the edge | Dev 3 + Test 2 = 5 |
| PM-2 | Incursion vectors: ellipses against R-4 polygons, alert through C-3, shown on the console | Dev 3 + Test 2 = 5 |
| PM-3 | Seeded manoeuvre scenarios; trajectory error measured at 30/60/120/300 s as evidence | Dev 2 + Test 1 = 3 |
| PM-4 | Seeded node-degradation generator for `system.health.v2` | Dev 2 + Test 1 = 3 |
| PM-5 | Offline training script (logistic regression) with calibration and held-out evaluation; signed weight file; model card | Dev 3 + Test 2 = 5 |
| PM-6 | Health inference at the core, `predicted_failure_probability_1h` filled, `FailoverGate` wired, explanation on the console | Dev 3 + Test 2 = 5 |

About **26 points**, all under Feature 3 (#12) except PM-1 and PM-2 (Feature 2, edge).

## Decisions for the Product Owner

1. **Start FR-2.1 without a learned model** (method A), adding learning only if measured short.
2. **Logistic regression for FR-2.2**, with no inference library in the product.
3. **Training tool:** Python with scikit-learn offline, or Rust with `linfa`. Both are free and run offline. Python is quicker to iterate; Rust keeps one language.
4. The **measures** in section 3 as the acceptance bar for the model stories.

## Sources

- `tract` (Sonos): pure-Rust ONNX/NNEF inference, MIT or Apache-2.0 — https://github.com/sonos/tract
- `linfa`: classical machine learning in pure Rust, logistic regression included, MIT or Apache-2.0 — https://github.com/rust-ml/linfa
- Blueprint 4.3 (failover trigger), FR-2.1, FR-2.2, section 3.2 (`system.health.v2`) — the Technical Architecture Blueprint master
