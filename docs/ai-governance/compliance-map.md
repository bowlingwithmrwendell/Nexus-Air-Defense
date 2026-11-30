# AI compliance map — NIST AI RMF 1.0 and the DoD AI ethical principles

**Story:** G-6 (#57) · **Feature:** Feature 5 — AI Governance (#51) · **Owner:** Product Owner · **Date:** 2026-11-30
**Purpose:** let a customer or an auditor trace each framework outcome to a Nexus control and to the evidence that it runs. Where there is no control yet, the gap is listed with an owner and a target sprint.

Nexus has **two kinds of AI**, and the frameworks apply to both:

```text
 1. AI used to BUILD Nexus      (Claude in delivery: drafts code, tests, docs)
      policy.md · risk-register.md R-1…R-7 · PR "AI use" section · governance check
 2. ML models INSIDE Nexus      (FR-2.1 trajectory, FR-2.2 health forecast)
      model-cards.md · crates/model-governance (registry, gate) · evidence files
```

## 1. NIST AI RMF 1.0 (NIST AI 100-1, January 2023)

Four functions; GOVERN runs through the other three.

| Function | What it asks (in short) | Nexus control | Evidence |
|---|---|---|---|
| **GOVERN** — policies, accountability, culture | Written policies; named accountability; roles and training; supplier and third-party risk | AI use policy (G-1): "AI drafts, humans approve and merge, AI is never in the runtime path". A named **accountable approver** on every PR (G-3). AI never approves or merges. Dependencies named and audited (R-6) | `docs/ai-governance/policy.md`; `pr-governance.yml` (`governance` check fails without the AI use section and approver); `Cargo.lock`, `cargo audit` in CI |
| | Risks of AI tools identified, with owners | AI risk register R-1…R-7 (G-2), each with owner, mitigation and control | `docs/ai-governance/risk-register.md` |
| | Data handling boundaries | Data boundary (G-4): what may and may never reach an AI tool; synthetic data only for development | `policy.md` § Data boundary; `secret-scan.yml` (gitleaks on every PR and merge, planted-secret tests); test that no AI SDK or AI service address is in shipped code |
| **MAP** — context, purpose, impacts | Intended purpose and context of each AI system; who is affected; limits | Model card per model version: purpose, training data, **limits**, owner, digest, whether it can trigger failover (G-5) | `docs/ai-governance/model-cards.md`: `edge-trajectory-extrapolation 1.0.0`, `core-health-forecast 1.0.0` |
| | Categorise the system and its risk | Failover-relevant models are flagged (`can_trigger_failover`) and pass through the 4.3 gate; others are advisory only | Card field; `crates/model-governance/src/gate.rs` |
| **MEASURE** — test, evaluate, monitor | Methods and metrics chosen and applied; held-out evaluation; trustworthiness characteristics measured | Acceptance bar agreed before training (Product Owner, 2026-11-29); held-out seeds never used to fit or tune; results on the card | `models/core-health-forecast/1.0.0/metrics.json` (precision 0.978, warning 39.5 min, calibration 0.012); `docs/ai-governance/evidence/edge-trajectory-extrapolation-1.0.0.json`; tests that fail if the evidence is stale |
| | Reproducibility | Same seeds, same bytes; Rust inference equals Python training on fixtures | `crates/health-forecast/tests/forecast.rs` (features to 1e-9, score to 1e-12) |
| | Explainability | Every failover-relevant evaluation logged with inputs, per-input contributions, score and a plain-language explanation | `gate.rs` `explain`; core `health_predictions` log |
| **MANAGE** — respond, recover, decommission | Risks prioritised and treated; humans can intervene; roll back | Independent human approval per model version; **one-step rollback**; only the approved digest runs; a score alone never fails over (Caution with "Fail over now" for the operator) | `crates/model-governance/src/registry.rs`; `Model::load` refuses a wrong digest (`MODEL_DIGEST_MISMATCH`); gate tests |
| | Incidents and exposures | A secret that reaches a prompt or commit is treated as exposed: rotate, tell the Product Owner, record it | `policy.md` § Data boundary, point 4 |

## 2. DoD AI ethical principles (adopted 24 February 2020)

| Principle | What it asks (in short) | Nexus control | Evidence |
|---|---|---|---|
| **Responsible** | People exercise appropriate judgment and remain responsible for development, deployment and use | A named human approver on every change; model versions approved by a person who is not the proposer; no automatic failover on a score alone | `governance` check; registry `MODEL_APPROVER_NOT_INDEPENDENT`; gate `CAUTION_FAIL_OVER_NOW` |
| **Equitable** | Deliberate steps to minimise unintended bias | Nexus models predict aircraft paths and machine health, not decisions about people. Bias here means **uneven accuracy across situations**: measured per flight profile and per failure kind, and shown on the cards | Trajectory evidence by profile (straight, turn, S-turns, approach, speed change); health results by failure kind and false alarms on non-failing nodes |
| **Traceable** | Transparent, auditable methods, data sources, design and documentation | Every PR records AI use; ADRs for design decisions; model cards with data source and digest; weight file digest checked at load | `docs/decisions/ADR-*`; PR template; `weights.json` SHA-256 on the card and in the core's log |
| **Reliable** | Explicit, well-defined uses; safety and effectiveness tested across the life cycle | Purpose and limits on each card; acceptance bars; held-out evaluation; tests that fail if measured quality slips; 20 repeated runs for every server test | Cards; `measured_quality_of_version_1_0_0_does_not_slip`; harness suites |
| **Governable** | Fulfil intended functions, detect and avoid unintended consequences; humans can disengage or deactivate | One-step rollback; only one active version; core runs on with no model if the file is refused; operator decides failover when nothing corroborates | Registry; core `health_model_refused` audit; gate |

## 3. Gaps

| Gap | Framework outcome | Owner | Target |
|---|---|---|---|
| **Models measured on synthetic data only.** Real-world accuracy unknown; cards say results are an upper bound | NIST MEASURE (validity in deployment context); DoD Reliable | Product Owner | Before first operational use: approved real-data evaluation (new risk register entry, new card version) |
| **Trajectory model cannot see turns** (PM-3: 27% inside the ellipse at 300 s on turns) | NIST MEASURE/MANAGE; DoD Reliable | Product Owner (decision in PM-3 PR) | Sprint 9: turning-flight model, then re-measure |
| **No monitoring of models in operation** (drift, alert rates, operator overrides) | NIST MEASURE 3 / MANAGE 4 (post-deployment monitoring) | Product Owner | Sprint 10: proposed story "model monitoring at the core" |
| **Registry not yet wired into the shipped core**: the approved digest comes from configuration in harness builds | NIST MANAGE; DoD Governable | Product Owner | With CORE-1 (core state store), Sprint 9–10 |
| **No training for reviewers and operators** on AI limits and the explanation text | NIST GOVERN 2 (roles, training); DoD Responsible | Product Owner | Before the first operator trial |
| **Explanation not yet on an operator console** (in the core's log only) | NIST MEASURE (explainability to users); DoD Traceable | Product Owner | Feature 4, core console |
| **No external review** of these mappings | NIST GOVERN (independent review) | Product Owner | When a customer or auditor is engaged |

## Sources

- NIST, *Artificial Intelligence Risk Management Framework (AI RMF 1.0)*, NIST AI 100-1, January 2023, and the AI RMF Playbook (airc.nist.gov)
- U.S. Department of Defense, adoption of the AI ethical principles, 24 February 2020 (defense.gov / army.mil), from the Defense Innovation Board's recommendations of October 2019

## Product Owner review

- [ ] The mapping above
- [ ] Each gap's owner and target
