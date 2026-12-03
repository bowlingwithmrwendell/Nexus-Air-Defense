# Backlog refinement — Sprints 8 and 9: no blind spots, operator control, hardening

**Status:** approved by the Product Owner, Dec 2, 2026: all seven questions as recommended; Sprint 8 runs Dec 2 – 15 and Sprint 9 Dec 16 – 29 (see `docs/sprints/sprint-8.md`).
**Why now:** Sprint 7 delivered its 48 committed points and 76 more from the Sprint 8–10 plan (#330) by Dec 2. The ready backlog fell to 10 points (CORE-5, CORE-6) against the two-sprint rule. The Product Owner asked on Dec 2 to refine, close Sprint 7 and start Sprint 8 as soon as possible.
**Sources:** `Architecture.MD`, the test catalog (`test-harness/catalog/test_catalog.yaml`), and items deferred in earlier refinements (`sprints-5-6-backlog.md`: "read-only and card + co-sign screens, declutter filters and the NO COVERAGE display come in the next console refinement").

## Where we start

```text
 Blueprint area                         built                                   gap
 ──────────────────────────────────────  ──────────────────────────────────────  ─────────────────────────────────────────
 4.3 Core failover                       CORE-1 … CORE-4, CORE-7                 CORE-5 failback (ready)
 4.5 Dual edge loss                      —                                       neighbour re-homing (edge) · NO COVERAGE (CORE-6, ready)
 FR-4.2 Alerting & ergonomics            C-3 tiered alerts                       declutter filters
 Principles 2–4 on the console           VIEW ONLY banner (C-2)                  sign-in, co-sign and failover controls on screen
 FR-1.1 Other feeds                      radar, ADS-B                            IFF, RF spectrum, environmental: "follow"
 FR-3.1 RBAC / ABAC                      sign-in roles: operator, supervisor     engineers, automated services, site scope
 Test plan: no test yet                  —                                       TC-G-03, TC-G-05, TC-G-13, TC-G-16, TC-S-03,
                                                                                 TC-4.3-06 (manual), TC-G-02, TC-S-07 (manual)
```

## Stories (84 points)

Points are Dev + Test, on the Fibonacci scale. Each story's acceptance criteria include failure cases. Each carries the AI governance line (G-1 … G-6 apply; synthetic data only).

### Feature 3 — Command Core & Failover (#12): already ready

| ID | Story | Blueprint · tests | Dev + Test | Depends on |
|---|---|---|---|---|
| **CORE-5** (#366) | **Controlled failback:** the primary resyncs before taking traffic; the operator approves; logged | 4.3 · TC-4.3-08 | 3 + 2 = **5** | CORE-3 (done) |
| **CORE-6** (#367) | **NO COVERAGE on dual edge loss:** the core marks the sector NO COVERAGE on every console within 1 s, last tracks shown stale, Warning/Critical, P1 | 4.5 · TC-G-10 | 3 + 2 = **5** | SC-2, C-3 (done) |

### Feature 2 — new Sub-feature 2.4 (#368), Neighbour re-homing (blueprint 4.5)

| ID | Story | Blueprint · tests | Dev + Test | Depends on |
|---|---|---|---|---|
| **RH-1** (#372) | **Re-home to the neighbour within 2 s:** when a site's primary and standby are both lost, its sensors move to the designated neighbour over the secondary feed path within ≤ 2 s; track IDs kept where the core can match them; logged; P1 to Security Operations and ATC Shift Supervisors | 4.5 · TC-G-10 | 5 + 3 = **8** | N-7, N-8, LF-1 (done) · **Q1** |
| **RH-2** (#373) | **The neighbour's capacity rule:** a neighbour takes another site's feeds only within its rated 750 tracks (3.4); if it cannot take them all in time, it takes none and the core marks the sector NO COVERAGE (CORE-6). Never a partial, silent picture | 4.5, 3.4 · TC-G-10 | 3 + 2 = **5** | RH-1, CORE-6, SC-1 |
| **RH-3** (#374) | **Return home:** when the site's own edge is back and healthy, feeds move home under a controlled return with no track break; logged | 4.5 · TC-G-10 (extended) | 3 + 2 = **5** | RH-1 · **Q2** |

### Feature 4 — new Sub-feature 4.2 (#370), Operator control on the console

| ID | Story | Blueprint · tests | Dev + Test | Depends on |
|---|---|---|---|---|
| **C-4** (#375) | **Declutter filters:** by classification, altitude band, sensor source and alert tier; per operator, never cached past sign-out; some items can never be hidden (**Q3**) | FR-4.2 | 3 + 2 = **5** | C-2, C-3 (done) |
| **C-5** (#376) | **Sign-in and session state on the console:** card sign-in screen; CONTROL or VIEW ONLY always shown; after islanding the operator signs in again from the console (A-8); nothing cached in the browser | Principles 1–3 · TC-4.1-05 | 3 + 2 = **5** | A-1b, A-8, C-1 (done) |
| **C-6** (#377) | **Isolated co-sign on the console:** operator card plus on-site supervisor co-sign, a 15-minute countdown, renewal and expiry shown, every step audited | Principle 4 · A-5a/b tests | 3 + 2 = **5** | A-5a, A-5b, C-5 |
| **C-7** (#378) | **Failover controls on the console:** "Fail over now" (CORE-4) and failback approval (CORE-5) as single-action controls for a supervisor; the TC-4.3-06 operator script prepared for people to run | 4.3 · TC-4.3-06 (manual) | 2 + 1 = **3** | CORE-4 (done), CORE-5 |

### Feature 1 — new Sub-feature 1.5 (#371), Roles and credential resilience (Feature 1 reopened)

| ID | Story | Blueprint · tests | Dev + Test | Depends on |
|---|---|---|---|---|
| **A-11** (#379) | **Roles and attributes beyond operators:** engineer and automated-service identities; site scope as an attribute (control only your own site's tracks; engineers push configuration but never override tracks); every refusal audited | FR-3.1 | 5 + 3 = **8** | A-1b, A-9 (done) · **Q4** |
| **HZ-2** (#380) | **CA down or mass expiry:** warnings well before certificates expire; renewal retried with backoff; no mass lockout, and nothing loosened while the CA is down | FR-3.2 · TC-G-05 | 3 + 2 = **5** | A-7c (done) |
| **HZ-3** (#381) | **Insider with valid credentials:** bulk track overrides or configuration pushes past a threshold are flagged, P1, audited; the two-person rule still holds | FR-3.3 · TC-G-16 | 5 + 3 = **8** | A-11 · **Q5** |

### Feature 2 — new Sub-feature 2.5 (#369), Edge hardening from the test plan

| ID | Story | Blueprint · tests | Dev + Test | Depends on |
|---|---|---|---|---|
| **HZ-1** (#382) | **Clock sync loss:** a drift of 2 s raises an alarm; islanding and replay stay ordered by sequence number, never by clock | 4.1 · TC-G-03 | 2 + 1 = **3** | N-6 (done) |
| **HZ-4** (#383) | **The standby carries full load:** after N+1 takeover at 750 tracks, the standby runs alone (time-compressed, as ADR-011); latency, drops and alarms recorded | 4.2, 3.4 · TC-S-03 | 2 + 1 = **3** | N-7, SC-1 (done) |
| **HZ-5** (#384) | **HSM failure:** a removed or failed key store marks the node untrusted and fails it over; keys are never exposed (simulated with SoftHSM2) | 4.2, 4.4 · TC-G-13 | 3 + 2 = **5** | N-7, N-8 (done) |

### Spikes (SP-5 under Feature 2; SP-6 under the NAD epic until Q6 is answered)

| ID | Spike | Blueprint | Dev + Test | Depends on |
|---|---|---|---|---|
| **SP-5** (#385) | **IFF, RF spectrum and environmental feeds:** the formats and standards, where each fits (track or health message), what can be built from public specifications only, proposed stories | FR-1.1 | 2 + 1 = **3** | — |
| **SP-6** (#386) | **Air-gapped release and staged rollout:** how a signed release reaches the sites offline, halts after the first failed node and rolls back, never updating a primary and its standby together | 1 (CI/CD) · TC-G-02 | 2 + 1 = **3** | — · **Q6** |

| | **Total** | | **84** | |

Blocked-by links are on the board: RH-2 by RH-1 and CORE-6; RH-3 by RH-1; C-6 by C-5; C-7 by CORE-5; HZ-3 by A-11.

## Questions for the Product Owner

Each question gives a recommendation. "Approve as recommended" answers them all.

| # | Question | Recommendation |
|---|---|---|
| **Q1** | RH-1: how is the neighbour chosen? | A ranked list of up to two neighbours per site, in the site's signed configuration (as OP-1's mode). The first with room takes the feeds |
| **Q2** | RH-3: when the site's edge returns, do feeds move home automatically or with a person's approval? | **A person approves**, as N-8's controlled return: the edge must be healthy for 60 s first, then a supervisor approves. Matches strict access by default |
| **Q3** | C-4: what can a declutter filter never hide? | Warning/Critical alerts, and HOSTILE or UNKNOWN tracks. A filter banner shows while any filter is on |
| **Q4** | A-11: the site-scope rule | Operators and supervisors control only their own site's tracks. Engineers push configuration but cannot override tracks. Services hold only the actions they are built for |
| **Q5** | HZ-3: the starting threshold | 5 track overrides in 10 minutes by one person, or any configuration push without a co-sign, raises a P1. Tunable later through change control |
| **Q6** | SP-6: where does release and rollout live on the board? | A new **Feature 6 — Release & Deployment** under the NAD epic. SP-6 sits there until its stories are refined |
| **Q7** | Sprint dates | **Sprint 8: Dec 3 – Dec 16** (10 working days). **Sprint 9: Dec 17 – Dec 30**, 8 working days (Dec 24–25 off) |

## Proposed Sprint 8 (42 points, 10 working days)

Planning average: **43.4** (Sprints 0–6 plus Sprint 7's committed 48; see the Sprint 7 review).

```text
 CORE-5 (failback) ──► C-7 (failover controls on the console)
 CORE-6 (NO COVERAGE) ──┐
 RH-1 (re-home ≤ 2 s) ──┴──► RH-2 (capacity rule)
 C-5 (sign-in on the console)     HZ-1 (clock drift)     HZ-2 (CA down)     SP-5 (feeds spike)
```

| Story | Points |
|---|---|
| CORE-5, CORE-6 | 10 |
| RH-1, RH-2 | 13 |
| C-5, C-7 | 8 |
| HZ-1, HZ-2 | 8 |
| SP-5 | 3 |
| **Total** | **42** |

**Sprint goal (proposed): No blind spots, and control on screen.** If a site loses both edges, its sensors move to a neighbour within 2 s, or the console shows NO COVERAGE within 1 s. Never a silent gap. Failback completes core failover. Operators sign in, and supervisors fail over and fail back, from the console.

## Proposed Sprint 9 (34 points, 8 working days)

C-4, C-6, RH-3 (15) · A-11 (8) · HZ-4, HZ-5 (8) · SP-6 (3). HZ-3 (8) follows A-11 and is the first Sprint 10 candidate.

## Backlog health after this refinement

| | Points | Ready? |
|---|---|---|
| Sprint 8 (proposed) | 42 | yes, once Q1 and Q7 are answered |
| Sprint 9 (proposed) | 34 | yes, once Q2–Q4 and Q6 are answered |
| Sprint 10 candidate (HZ-3) | 8 | yes, once Q5 is answered |
| **Refined and ready** | **84** | meets the two-sprint rule (Sprint 8 at 43 + Sprint 9 at 8 days, about 35 = 78) |

**Not refined yet** (next refinement, before Sprint 8's midpoint on Dec 9): the stories SP-5 and SP-6 propose; TC-S-07 scale-out (manual, needs hardware); the Phase 4 view of staging and real-sensor trials.

## Data boundary

Unchanged: all work uses synthetic data, public specifications and openly published datasets only (G-2 R-3, G-4). No real sensor, node or credential data goes to an AI tool.
