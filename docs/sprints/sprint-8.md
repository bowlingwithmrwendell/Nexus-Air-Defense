# Sprint 8 — Planning, Review and Retrospective

**Sprint:** 8 (no blind spots, control on screen) · **Dates:** Dec 2 – Dec 15, 2026 (Sprint 7 closed early, Dec 2, with #387) · **Status:** IN PROGRESS
**Product Owner / Scrum Master:** Wendell Killette · **Board:** Nexus Air Defense — Delivery · **Planned:** Dec 2, 2026

## Sprint goal

**No blind spots, and control on screen:** a site that loses both edges keeps its sensors on a neighbour within 2 s, or every console shows NO COVERAGE within 1 s. Never a silent gap.

**MVP increment:** Sprint 7 made the shipped system live end to end, with core failover and predictions built ahead. Sprint 8 closes the last two availability gaps in the blueprint and puts operator control on the screen:
- **Dual edge loss (4.5):** neighbour re-homing, its capacity rule, and NO COVERAGE.
- **Failback (4.3)** completes core failover; supervisors fail over and fail back from the console.
- **Operators sign in** and always see CONTROL or VIEW ONLY on the console.
- **Hardening from the test plan:** clock drift (TC-G-03) and CA down or mass expiry (TC-G-05).
- **A spike** for the feeds that "follow" in FR-1.1: IFF, RF spectrum and environmental.

## Scope (Product Owner decision, 2026-12-02: go, as proposed, 42 points; from `docs/refinement/sprints-8-9-backlog.md`)

| Story | Points (Dev + Test) | Dev | Test | Depends on |
|---|---|---|---|---|
| CORE-5 Controlled failback (#366) | 3 + 2 = 5 | Jerald | AshokK | CORE-3 (done) |
| CORE-6 NO COVERAGE on dual edge loss (#367) | 3 + 2 = 5 | Mohammed | Biju | SC-2, C-3 (done) |
| RH-1 Re-home to the neighbour within 2 s (#372) | 5 + 3 = 8 | Shawm | Srinivas | N-7, N-8, LF-1 (done) |
| RH-2 The neighbour's capacity rule (#373) | 3 + 2 = 5 | Ashok | AshokK | RH-1, CORE-6 |
| C-5 Sign-in and session state on the console (#376) | 3 + 2 = 5 | Mohammed | Biju | A-1b, A-8, C-1 (done) |
| C-7 Failover controls on the console (#378) | 2 + 1 = 3 | Jerald | AshokK | CORE-4 (done), CORE-5 |
| HZ-1 Clock sync loss (#382) | 2 + 1 = 3 | Ashok | Biju | N-6 (done) |
| HZ-2 CA down or mass expiry (#380) | 3 + 2 = 5 | Gorge | Srinivas | A-7c (done) |
| SP-5 Spike: IFF, RF spectrum and environmental feeds (#385) | 2 + 1 = 3 | Gorge | Srinivas | — |
| **Total** | **42** | | | |

### Capacity

| | Points |
|---|---|
| Proposed | 42 |
| Planning average (Sprints 0–6, plus Sprint 7's committed 48) | 43.4 |
| Working days | 10 |

### Load by person (assigned by points, Sprint 7 action 9)

| Developer | Dev pts | | Tester | Test pts |
|---|---|---|---|---|
| Shawm | 5 | | Srinivas | 6 |
| Jerald | 5 | | AshokK | 5 |
| Mohammed | 6 | | Biju | 5 |
| Ashok | 5 | | | |
| Gorge | 5 | | | |

OB1 (Product Owner) and Dhavala (Business Analyst) are on every story.

### Build order

```text
 week 1:  CORE-5 (failback) ──► C-7 (failover controls on the console)
          CORE-6 (NO COVERAGE)     RH-1 (re-home ≤ 2 s) ──► RH-2 (capacity rule; needs CORE-6)
          C-5 (sign-in on the console)   HZ-1 (clock drift)   HZ-2 (CA down)   SP-5 (spike)
 week 2:  TC-G-10 end to end on the finished path ──► Sprint Review demo
          Sprint 9's remaining refinement (SP-5's stories) before the midpoint, Dec 8
```

Merge order when PRs overlap: CORE-5 before C-7, RH-1 and CORE-6 before RH-2. One story, one PR, merged in order (Sprint 7 action).

### Definition of Ready

All nine stories have acceptance criteria with failure cases, Dev + Test estimates, an AI governance line and a parent on the board. The Product Owner approved all seven refinement questions as recommended on Dec 2, and each answer is recorded on its issue:

| # | Decision | Recorded on |
|---|---|---|
| Q1 | Neighbour from a ranked list of up to two in the site's signed configuration | RH-1 (#372) |
| Q2 | Return home: a supervisor approves after 60 s healthy | RH-3 (#374) |
| Q3 | Filters never hide Warning/Critical or HOSTILE/UNKNOWN | C-4 (#375) |
| Q4 | Control of own site only; engineers configure but never override tracks | A-11 (#379) |
| Q5 | Insider P1 at 5 overrides in 10 min, or any push without a co-sign | HZ-3 (#381) |
| Q6 | New Feature 6 — Release & Deployment (#388); SP-6 under it | SP-6 (#386) |
| Q7 | Sprint 8 starts today, **Dec 2 – 15** (moved up a day by the Product Owner); Sprint 9 **Dec 16 – 29** (8 working days) | every Sprint 8 story |

**Tasks:** 17 sub-issues, #389–#405, created at planning.

## Carried from the Sprint 7 retrospective

1. Test every story against the real thing it depends on.
2. Tests that start a server use `nexus-test-net`, wait for the subscription, and are run 20 times before the PR opens.
3. Push work in progress to its branch after every step.
4. One session owns the sprint; check open branches and PRs before starting work.
5. Record each Product Owner decision on its issue.
6. Timing and capacity tests run on a release build.
7. No branch without a story card in the current sprint.
8. Refine as soon as the ready backlog falls below two sprints.
9. Assign dev and test by points, not by count.
10. Still open from Sprint 1: decide on automating parent status on the board.

## Review: what was delivered

*To be written at the Sprint 8 Review.*

## Retrospective

*To be written at the Sprint 8 Retrospective.*
