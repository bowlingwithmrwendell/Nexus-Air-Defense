# Model cards and model lifecycle

**Story:** G-5 (#56) · **Feature:** Feature 5 — AI Governance (#51) · **Owner:** Product Owner
**Applies to:** every machine-learning model in Nexus: trajectory prediction (FR-2.1) and system health forecasting (FR-2.2). **Code:** `crates/model-governance`.

These are the product's own models, running on its own hardware. They are not AI services: the [AI use policy](policy.md) still holds, so no AI service or API runs in the product. This page is about how Nexus's own models are described, approved, changed and explained.

## The short version

> **No card, no model. No independent approval, no run. One step back, any time. Every failover-relevant prediction is logged and explained.**

## 1. Model card

Every version has a card before it can be proposed. The registry refuses an incomplete card (`MODEL_CARD_INCOMPLETE`).

| Field | What goes in it | Example |
|---|---|---|
| `model` | Stable name | `core-health-forecast` |
| `version` | This version | `1.0.0` |
| `purpose` | What it is for, and the requirement | FR-2.2: probability a regional core fails within 1 h |
| `training_data` | What it learned from. Synthetic only unless the Product Owner says otherwise (G-2 R-3) | Simulator health telemetry, seeds 1–500 |
| `limits` | Where not to trust it: ranges, conditions, known failure modes | Untrusted with under 5 min of history |
| `owner` | The person accountable for it | `ops.lead` |
| `artifact_sha256` | Digest of the model file, so the approved bytes are the bytes that run | 64 hex characters |
| `can_trigger_failover` | True if its output can lead to failover. Then every prediction is logged (section 3) | `true` |

### Template

```markdown
## Model card: <model> <version>

- **Purpose:** <what it predicts, for which requirement (FR-2.1 / FR-2.2)>
- **Training data:** <source, size, synthetic or approved real, date range>
- **Limits:** <inputs, ranges and conditions where it must not be trusted>
- **Owner:** <person>
- **Artifact SHA-256:** <digest>
- **Can trigger failover:** <yes / no>
- **Evaluation:** <how it was tested, on what data, results>
```

## 2. Lifecycle

```text
 propose (card + artifact) ─► PENDING ─► approve ─► APPROVED ─► activate ─► ACTIVE
                                           │                                  │
                         a named person, not the proposer      rollback: one step back to the
                         (MODEL_APPROVER_NOT_INDEPENDENT)      version that was active before
```

| Step | Rule | Refusal |
|---|---|---|
| Propose | Complete card; a new version number | `MODEL_CARD_INCOMPLETE`, `MODEL_VERSION_EXISTS` |
| Approve | A named person who is **not** the proposer | `MODEL_APPROVER_NOT_INDEPENDENT` |
| Activate | Only an approved version. The one it replaces is retired | `MODEL_NOT_APPROVED` |
| Roll back | One step: the version active before the current one | `MODEL_NO_ROLLBACK_TARGET` |

- **One active version per model.** Nothing else runs.
- **Every step is audited** as `security.audit.v1` (ALLOW or DENY with its code), including refusals.
- **AI can draft a card; a person approves.** The approver is never the AI and never the proposer (G-3).

## 3. Failover-relevant predictions (blueprint 4.3)

A score alone never fails a core over. The gate applies the blueprint's rule:

| Condition | Decision | What the operator sees |
|---|---|---|
| Score at or below 0.85, or missing | `NO_ACTION` | Nothing (still logged) |
| Above 0.85, but not yet 3 evaluations over at least 30 s | `NO_ACTION` | Nothing (still logged, "watching") |
| Sustained, and **no** independent health signal agrees | `CAUTION_FAIL_OVER_NOW` | A Caution with the single-action "Fail over now" control |
| Sustained, **and** corroborated (DEGRADED status, or a metric past its alarm level) | `RECOMMEND_FAILOVER` | Failover recommended, with the reason |

**Every evaluation is logged:** subject, model, version, inputs, each input's contribution, score, threshold, how many above-threshold scores in a row, what corroborated it, the decision, and the explanation. A later failover can be traced back check by check.

### Plain-language explanation (example)

> CORE-01 failure risk 91% in the next hour, mainly because of cpu_pct 97, link_latency_ms 240, thermal_c 88 (model core-health-forecast 1.0.0). Above 85% for 3 checks and confirmed by DEGRADED status: failover recommended.

The three inputs that pushed the score up most are named with their values. The model version is always named, so the operator and the security officer know which version said it.

## 4. Cards

### Model card: edge-trajectory-extrapolation 1.0.0

- **Purpose:** FR-2.1: where each edge track will be 30, 60, 120, 180 and 300 s ahead, with a 95% ellipse (PM-1). Input to the incursion vectors of PM-2.
- **Training data:** none. A physics model: the edge tracker's two motion models flown ahead on their current velocity (Product Owner, 2026-11-29: "start without a learned model"). Tested on synthetic radar only.
- **Limits:** cannot see intent, so a turn or climb that has not started is outside it. Not given for a track with fewer than 3 reports or a stale track (no report for 6 s); horizons outside 30–300 s are refused. **Conservative on straight flight:** the ellipse also allows for a manoeuvre, so on 200 synthetic straight flights the truth was inside it every time at every horizon (about 0.3 NM semi-major at 30 s, 6.3 NM at 300 s). PM-3 measures it on manoeuvring traffic and may narrow `PREDICT_Q`; that is a new version.
- **Owner:** Product Owner (to confirm)
- **Artifact SHA-256:** `b2cbc1eb483890d485f535686aaa97323295ce20f90afd78e488ef9f22060daf` (SHA-256 of `nexus_tracker::parameters_json()`; a test fails if the running constants differ)
- **Can trigger failover:** no
- **Evaluation:** `crates/tracker/tests/predict.rs`: coverage of the 95% ellipse on 200 straight flights (≥ 95% required; 100% measured), median error at 300 s under 1 NM, wider ellipses in a standard-rate turn, refusals. Held-out manoeuvre evaluation comes with PM-3.

### Model card: core-health-forecast 1.0.0

- **Purpose:** FR-2.2: probability that a node fails within the next hour, from its last 15 minutes of `system.health.v2` (PM-5). Its score goes to the failover gate (blueprint 4.3), which needs it above 0.85 for 3 evaluations over at least 30 s *and* an independent health signal before it recommends failover.
- **Training data:** synthetic only (G-4): `nexus-health-sim` (PM-4) seeds 1–600 to fit and 601–800 to calibrate. 40% healthy nodes, 10% recovering load spikes, 50% thermal runaway, memory leak, link degradation or HSM loss. No real node data.
- **Method:** logistic regression on 23 features (`tools/health-model/features.py`), Platt-calibrated and folded into the weights; scikit-learn 1.5.2 offline (Product Owner, 2026-11-29). The product computes a dot product and a sigmoid (PM-6), with no inference library.
- **Limits:** no score with under 15 minutes of history. Knows only the four synthetic failure kinds and their synthetic shapes: **real failures will look different**, so these results are an upper bound until it is checked against approved real data. A failure with no warning in the metrics (sudden power loss) is not predicted. Not to be used for edge failover (4.2).
- **Owner:** Product Owner (to confirm)
- **Artifact SHA-256:** `d78e1cd4fe2491cde39f1e6707195b8f1d5ded4b7efc54a5f5116cd87d1b81f8` (`models/core-health-forecast/1.0.0/weights.json`)
- **Can trigger failover:** yes, only through the gate (score, persistence and corroboration), never alone
- **Evaluation:** held-out seeds 801–1000, scored once (`metrics.json`): precision 0.978 at 0.85 (bar ≥ 0.90), median warning 39.5 min (bar ≥ 15), calibration error 0.012 (bar ≤ 0.05), all 93 failing nodes warned, 0 sustained alarms on the 107 nodes that did not fail. Training twice gives the same bytes.

## Product Owner review

- [ ] The card fields above, and synthetic-only training data unless you say otherwise
- [ ] One independent approver (not the proposer) per version, rather than two-person approval
- [ ] One-step rollback to the previously active version
- [ ] The explanation wording
