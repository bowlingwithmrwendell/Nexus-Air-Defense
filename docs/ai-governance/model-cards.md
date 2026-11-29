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

## Product Owner review

- [ ] The card fields above, and synthetic-only training data unless you say otherwise
- [ ] One independent approver (not the proposer) per version, rather than two-person approval
- [ ] One-step rollback to the previously active version
- [ ] The explanation wording
