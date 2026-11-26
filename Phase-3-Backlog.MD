# Nexus Air Defense — Phase 3 Backlog

**Status: DRAFT for review.** Phase 3 builds the real system that the 59 tests in `test-harness/` already describe. Every story links to the blueprint section it implements and the test cases that prove it. A story is done only when those tests pass against the simulator interface and, once staging exists, against staging.

## Hierarchy

Work is tracked in GitHub as linked sub-issues: **Epic → Feature → Sub-feature → Story**.

```
Epic: NAD — Nexus Air Defense (#36)
├── Feature 0 — Platform Foundations (#10) ........ F-1 … F-7
├── Feature 1 — Secure Operator Access (#11)
│   ├── Sub-feature 1.1 — Hardware sign-in and short-lived tokens .... A-1
│   ├── Sub-feature 1.2 — Isolated-mode access (fail closed) ......... A-2 … A-5
│   ├── Sub-feature 1.3 — Revocation and reconnect ................... A-6 … A-8
│   └── Sub-feature 1.4 — Audit and breach containment ............... A-9, A-10
├── Feature 2 — Edge Sensing & Islanding (#13)
├── Feature 3 — Command Core & Failover (#12)
└── Feature 4 — Operator Console (#14)
```

Below, "Epic 0–4" in the build order maps to Features 0–4.

## Build order

| Order | Epic | Blueprint | Why this order |
|---|---|---|---|
| 0 | Foundations | 1 | Decisions and scaffolding every epic needs |
| 1 | Access & Identity Service | Design Principle, 2.3, 4.1, 4.4 | Every other component depends on the access rules |
| 2 | Edge Node | 2.1, 3.1, 3.2, 4.1, 4.2, 4.5 | Takes in sensor data and handles islanding |
| 3 | Command Core | 2.2, 3.3, 4.3 | Aggregates edge data, predicts failures, fails over |
| 4 | Operator Console | 2.4 | The screen operators use |

## Epic 0 — Foundations (Sprint 0)

| ID | Story | Done when |
|---|---|---|
| F-1 | Choose languages and runtimes for edge, core and console | Decision recorded in `docs/decisions/`, with the reason for each |
| F-2 | Choose the message bus for edge-to-core telemetry | Meets FR-1.1 (deterministic, low latency) and runs air-gapped |
| F-3 | Choose the directory service and hardware token type (smart card / PIV) and HSM or TPM model | Works offline, supports card + co-sign, no credential caching |
| F-4 | Repository layout for `services/`, shared schemas and infrastructure-as-code | Schemas for `telemetry.track.v1`, `system.health.v1` and `security.audit.v1` live in one place, used by services and the harness |
| F-5 | Connect services to the harness through the existing `target.py` interface | The same tests run against the simulator and against real services |
| F-6 | CI builds every service and runs the harness on every pull request | Runs on pull requests only (keeps Actions use inside the free allowance); green CI is part of the Definition of Done. _Updated 2026-11-26 (Product Owner): Rust CI also runs on each merge to `main` to keep a warm build cache for PRs (see `Repo-Safeguards.MD`)._ |
| F-7 | Free-tier repo safeguards: pull-request-only rule, local pre-push hook, nightly `main` audit, CODEOWNERS | All four in place and documented in `Repo-Safeguards.MD`; a test direct commit is caught by the audit |

## Epic 1 — Access & Identity Service (Sprints 1–3)

Rules it must follow without exception: **no cached logins, fail closed, seeing never stops, two people on-site for control while cut off, everything logged, changes only by customer request.**

| ID | Story | Blueprint | Tests |
|---|---|---|---|
| A-1 | Operators sign in against the core directory with a hardware card. Tokens last ≤ 15 min and are checked against device posture | FR-3.1, FR-3.2 | TC-4.4 series |
| A-2 | No credential is ever cached on an edge node. Any login attempt from cache is refused and logged | Principle 1, 4.1 | TC-4.1-05, TC-G-01 |
| A-3 | When an edge islands, every session (including ones already signed in) drops to read-only within 100 ms. Remote sessions and API tokens end | Principle 2, 4.1 | TC-4.1-06, TC-G-01 |
| A-4 | Read-only never blocks the track display, which keeps updating at ≥ 10 Hz | Principle 3, FR-4.1 | TC-4.1-06 |
| A-5 | While isolated, control needs the operator's card checked by the edge HSM plus an on-site supervisor co-sign. A grant lasts ≤ 15 min | Principle 4 | TC-G-01 |
| A-6 | Revocations are pushed to edges ahead of telemetry. A connected edge rejects a revoked credential within 1 s | DD-01 §1 | TC-G-01 |
| A-7 | On reconnect, the edge applies the revocation list before replaying telemetry or accepting any non-local session. Revoked sessions end within 1 s, actions are flagged `REVOKED_WHILE_ISOLATED`, and a P1 goes to Security Operations | 4.1, DD-01 §6–7 | TC-G-01 |
| A-8 | After reconnect, sessions stay read-only until the operator signs in again | 4.1 | TC-G-01 |
| A-9 | Every sign-in, co-sign, grant, denial and control action is written to the WORM security log in `security.audit.v1` format | Principle 5, FR-3.3 | TC-4.4 series |
| A-10 | Breach containment: invalid mTLS certificate, failed verification or unauthorized binary revokes tokens, isolates the host and raises a P1 | 4.4 | TC-4.4-01 to -09 |

## Epics 2–4 (outline, detailed when Epic 1 is underway)

- **Edge Node:** sensor ingestion and Kalman tracking (≤ 50 ms), encrypted backhaul, islanding on loss or latency, 72-hour encrypted buffer with ordered replay, N+1 standby takeover (≤ 150 ms), neighbor re-homing (≤ 2 s) and NO COVERAGE (≤ 1 s).
- **Command Core:** cross-sensor correlation, health and failure prediction, corroborated failover (RTO ≤ 5 s, RPO 0), the degraded-core definition, 5,000-track baseline capacity.
- **Operator Console:** dark tactical display at ≥ 10 Hz, Advisory / Caution / Warning alerts with single-action acknowledgment, read-only and card + co-sign flows, NO COVERAGE and stale-track display.

## Open decisions

| Decision | Options | Needed by |
|---|---|---|
| Rejoin wait after a cut or lossy link | **Decided: 200 ms** of healthy link (Product Owner, 2026-11-15). Latency-triggered islanding keeps its 10 s rule. See DD-03 | Closed |
| Languages, message bus, directory, hardware token, HSM | See F-1 to F-3 | Sprint 0 |
| GitHub plan | **Decided: stay on GitHub Free** (budget rule: free-tier tools only). Revisit only if a second person gets write access | Closed |

## Definition of ready (every story)

Matches the board's **Ready for Development** column. A story is ready when:

1. It links the blueprint section it implements.
2. It lists the test IDs that prove it.
3. It has acceptance criteria, including failure cases (fail closed, refused and logged).
4. It has no open questions.
5. It is sized (Dev + Test points).
6. It has an **AI governance** line citing the G-2 risks that apply (`docs/ai-governance/risk-register.md`). Applies to stories created from 2026-11-17; earlier stories are not edited (R-7).

## Definition of done (every story)

1. The linked tests pass against the simulator interface, with evidence files saved.
2. No access rule loosened; any conflict between a test and a rule goes to the product owner first.
3. Pull request reviewed and merged with the CI check passing.
4. Blueprint unchanged, or changed through the Google Doc master copy first.
5. The pull request's **AI use** section is complete (G-1, `docs/ai-governance/policy.md`).
