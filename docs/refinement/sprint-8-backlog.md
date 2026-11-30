# Backlog refinement — Sprint 8: predictions and the command core

**Status:** proposed for the Product Owner (Nov 29, 2026). Nothing here is committed; tasks are created only at Sprint 8 Planning.
**Why now:** the working agreement of 2026-11-29 asks for two sprints of refined, ready work at all times. On Nov 29 the backlog held one (Sprint 7, 48 points). This refinement adds Sprint 8 before Sprint 7's midpoint (Dec 5).
**Scope asked for:** E-4 (#61), E-5 (#63), the SP-3 model stories PM-1 … PM-6, the decomposition of Feature 3 (#12), and G-6 (#57).

## Where we start

```text
 Feature 3 — Command Core & Failover (#12), blueprint 2.2, 3.3, 4.3, 4.5
 ─────────────────────────────────────────────────────────────────────────────
 done or in Sprint 7      SC-2 core intake at 7,500 · SP-3 spike · G-5 FailoverGate
 gap                      predictions (FR-2.1, FR-2.2) · core state with RPO 0 ·
                          degraded-core rule · failover in ≤ 5 s · failback ·
                          cross-edge correlation · NO COVERAGE on dual edge loss
```

## E-4 and E-5 — already delivered

Both were built and merged in **Sprint 2** and closed by the Product Owner (E-4 on Nov 24, E-5 on Nov 23). They are not backlog work. What is missing is the board record:

| Story | Delivered | Points recorded in Sprint 2 | Proposed Dev + Test for the board |
|---|---|---|---|
| E-4 Edge reports ISOLATED within 100 ms (#61) | Sprint 2, link monitor HEALTHY ⇄ DEGRADED ⇄ ISOLATED (#135) | 8 | **5 + 3 = 8** (Product Owner, 2026-11-29: put on the board) |
| E-5 ADR-004 WORM security log (#63) | Sprint 2, ADR-004 (#121, decision in #134) | 2 | left as a 2-point total (Product Owner, 2026-11-29: E-4 only) |

Sprint 2 recorded single totals, before the Dev + Test split started in Sprint 3. The split keeps the total unchanged, so no past velocity moves. They do not count toward the two-sprint rule.

## Feature 3 decomposed

Three new sub-features under Feature 3 (#12):

```text
 Feature 3 — Command Core & Failover (#12)
 ├── Sub-feature 3.1  Predictive analytics (FR-2.1 core side, FR-2.2)     PM-3, PM-4, PM-5, PM-6
 ├── Sub-feature 3.2  Core state and failover (4.3)                       SP-4, CORE-1 … CORE-5
 └── Sub-feature 3.3  System picture (2.2, 4.5)                           CORR-1, CORE-6
     (already under #12: SC-2, SP-3)
 PM-1 and PM-2 run at the edge, so they sit under Sub-feature 2.1 (#195).
```

### Stories (about 76 points)

| ID | Story | Blueprint · tests | Dev + Test | Depends on | Ready? |
|---|---|---|---|---|---|
| **PM-1** | **Trajectory extrapolation 30–300 s** from the edge tracker's state, with 95% ellipses, at the edge | FR-2.1 | 3 + 2 = **5** | SP-3 decision 1 | yes |
| **PM-2** | **Incursion vectors:** predicted ellipses checked against R-4 protected zones; alert through C-3, shown on the console | FR-2.1, FR-4.2 | 3 + 2 = **5** | PM-1 | yes |
| **PM-3** | **Seeded manoeuvre scenarios;** trajectory error measured at 30 / 60 / 120 / 300 s and kept as evidence | FR-2.1, G-5 | 2 + 1 = **3** | — | yes |
| **PM-4** | **Seeded node-degradation generator** for `system.health.v2` (synthetic only) | FR-2.2, G-4 | 2 + 1 = **3** | — | yes |
| **PM-5** | **Offline training** in Python with scikit-learn (logistic regression) with calibration and held-out evaluation; signed weight file; model card | FR-2.2, G-5 | 3 + 2 = **5** | PM-4 | yes |
| **PM-6** | **Health inference at the core:** `predicted_failure_probability_1h` filled, `FailoverGate` wired, explanation on the console | FR-2.2, 4.3 · TC-4.3-03, TC-4.3-04 | 3 + 2 = **5** | PM-5 | yes |
| **PM-7** | **Turning-flight prediction:** a constant-turn-rate model alongside the straight-line one, so a track already in a turn is predicted along its arc; re-measured on PM-3's held-out flights, then PM-2 re-checked (Product Owner, 2026-11-29: PM-3 option 2, after option 1) | FR-2.1 · PM-3 evidence | 3 + 2 = **5** | PM-2, PM-3 | yes |
| **SP-4** | **Spike: core state store and region-to-region replication.** RPO 0 needs a write acknowledged in both regions. Options: NATS JetStream clustered streams (already ADR-002), an embedded Raft library, or a replicated database. Measures commit latency against the 50 ms degraded rule | 4.3 · TC-4.3-02, TC-4.3-07 | 2 + 1 = **3** | — | yes |
| **CORE-1** | **Core state with no lost writes:** three consensus nodes per region; every acknowledged track and audit write survives the loss of the active core; quorum loss stops writes safely with a P1 | 4.3 · TC-4.3-02, TC-4.3-07 | 5 + 3 = **8** | SP-4 | yes (SP-4 decided 2026-11-29) |
| **CORE-2** | **Degraded-core rule:** a node lost > 5 s or write-commit latency > 50 ms for 10 s marks the core DEGRADED (Caution); exact boundaries tested | 4.3 · TC-4.3-05 | 3 + 2 = **5** | CORE-1 | yes (SP-4 decided 2026-11-29) |
| **CORE-3** | **Failover to the secondary core in ≤ 5 s:** operator sessions and edge tunnels move; no re-login, no lost acknowledgment | 4.3 · TC-4.3-01, TC-4.3-06 | 5 + 3 = **8** | CORE-1, CORE-2 | yes (SP-4 decided 2026-11-29) |
| **CORE-4** | **Corroborated predictive failover:** score > 0.85 for 3 evaluations over ≥ 30 s plus DEGRADED or an alarm metric; a score alone gives a Caution with a single-action "Fail over now" | 4.3 · TC-4.3-03, TC-4.3-04 | 3 + 2 = **5** | PM-6, CORE-3 | yes (SP-4 decided 2026-11-29) |
| **CORE-5** | **Controlled failback:** the primary resyncs before taking traffic; operator approves; logged | 4.3 · TC-4.3-08 | 3 + 2 = **5** | CORE-3 | yes (SP-4 decided 2026-11-29) |
| **CORE-7** | **Third site:** a vote-and-copy replica site with no operators (config, mTLS, monitoring); TC-4.3-07 with each site lost in turn (SP-4 decision 4) | 4.3 · TC-4.3-07 | 3 + 2 = **5** | CORE-1 | yes |
| **CORR-1** | **One system track per aircraft across edges:** where edge coverage overlaps, the core joins their tracks into one; duplicates and swaps counted | 2.2, FR-1.2 | 5 + 3 = **8** | SC-2 | yes |
| **CORE-6** | **NO COVERAGE on dual edge loss:** when no neighbour takes a lost site's feeds in time, the core marks the sector NO COVERAGE on every console within 1 s, shows its last tracks as stale, Warning/Critical alert, P1 | 4.5 | 3 + 2 = **5** | SC-2, C-3 | yes |
| | **Feature 3 total** (with PM-7, CORE-7) | | **83** | | |
| **G-6** | NIST AI RMF and DoD Responsible AI mapping (#57) | G-1 | 1 + 2 = **3** | G-5 | yes |
| | **All proposed** | | **86** | | |

Neighbour re-homing itself (4.5, edge side) stays with Feature 2.

## Proposed Sprint 8 (29 points, 7 working days)

**Product Owner, 2026-11-29: Sprint 8 has 7 working days** (of the usual 10). At 42.7 points per 10 days that is about **30 points**.

```text
 SP-4 (core state spike)      PM-4 (degradation data) ──► PM-5 (training) ──► PM-6 (core inference)
 PM-1 (trajectory) ──► PM-2 (incursions)        PM-3 (scenarios, evidence for PM-1)
```

| Story | Points |
|---|---|
| SP-4 | 3 |
| PM-1, PM-2, PM-3, PM-4, PM-5, PM-6 | 26 |
| **Total** | **29** (7 days × 4.27 a day ≈ 30) |

Sprint 8 runs **Dec 13 – Dec 26**. CORR-1, CORE-6 and G-6 (16 points) move to Sprint 9.

**Sprint 9 (Dec 27 – Jan 9), 10 working days assumed:** PM-7 (5), CORR-1, CORE-6, G-6 (16), then CORE-1, CORE-2 (13) once SP-4 answers = **34 points**. CORE-3, CORE-4, CORE-5 (18) go to Sprint 10.

## Backlog health after this refinement

| | Points | Ready? |
|---|---|---|
| Sprint 7 (committed) | 48 | yes |
| Sprint 8 (proposed) | 29 | **yes** (SP-3 decisions answered 2026-11-29) |
| Sprint 9 candidates ready now (PM-7, CORR-1, CORE-6, G-6) | 21 | yes |
| Sprint 9–10 Feature 3 candidates (CORE-1 … CORE-5, CORE-7) | 36 | yes (SP-4 decided 2026-11-29) |
| **Refined and ready** | **98** (48 + 29 + 21) | meets the ~85-point (two-sprint) rule |

## Delivery forecast

From the 42.7-point average (range 31–55 over seven sprints):

| What | Points left | Expected | Range |
|---|---|---|---|
| Sprint 7 goal (live feeds, bus, 750 per edge) | 48 committed | **Dec 12, 2026** | all 9 built: 6 merged, LF-2 and SP-3 in review, SC-2 ready for its PR (opens Dec 1) |
| Predictions (FR-2.1, FR-2.2) | 26 | **Dec 26, 2026** (end of Sprint 8, sized to its 7 days) | Jan 9 if a model misses its measure |
| Feature 3 complete (failover, RPO 0, correlation, NO COVERAGE) | 73 + G-6 | **Jan 23, 2027** (end of Sprint 10) | Feb 6 (Sprint 11) at the lowest velocity, or if SP-4 finds cross-region RPO 0 is costly |

Not in this forecast: Features 2 and 4 still have open sub-features (#199, #200, #201) that are not yet sized. A whole-product date needs them refined first, which is proposed for Sprint 8 refinement.

## Open questions for the Product Owner

1. **SP-3 decisions (#328) — answered 2026-11-29:** method A for trajectories, logistic regression for health, and the section 3 measures as the acceptance bar are all approved. Training tool: Python with scikit-learn first, offline; the product reads the signed weights in Rust; Rust with `linfa` later only if wanted. All six PM stories are ready.
2. ~~Region-to-region RPO 0~~ **Answered by SP-4 (approved 2026-11-29):** three sites; JetStream R3; nearest site within ~30 ms; CORE-7 added. Original question: blueprint 4.3 says "synchronous Raft consensus across core state stores". Across regions, that adds the link's round trip to every write. SP-4 will measure it. Is a write that waits for the second region acceptable, or should RPO 0 apply within a region only?
3. ~~Christmas capacity~~ **Answered:** 7 working days; Sprint 8 resized to 29 points.
4. ~~E-4 and E-5 splits~~ **Answered:** E-4 only (5 + 3).

## Data boundary

All model work uses synthetic data only: seeded scenarios and seeded degradation (G-2 R-3, G-4). No real sensor or node data goes to an AI tool.
