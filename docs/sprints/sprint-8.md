# Sprint 8 — Planning, Review and Retrospective

**Sprint:** 8 (no blind spots, control on screen) · **Dates:** Dec 2 – Dec 15, 2026 (Sprint 7 closed early, Dec 2, with #387) · **Status:** CLOSED Dec 6, 2026 (89 points delivered)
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

## Mid-sprint pull-in (Product Owner decision, 2026-12-03)

All nine committed stories (42 points) were merged on **Dec 3, day 2 of 10**: CORE-5 #407, CORE-6 #414, RH-1 #410, RH-2 #418, C-5 #416, C-7 #412, HZ-1 #413, HZ-2 #409, SP-5 #411. Also merged: the ADR-019 renumber (#417) and the CI fix that runs the 36 key-store services tests that used to be skipped (#419).

**Decision (Wendell, 2026-12-03):** "Pull in stories by priority to keep the team allocated in this sprint. Once done, evaluate our velocity and make the appropriate changes." Pulled-in stories are built in Sprint 8 and recorded here with their planned sprint (Sprint 9), as we always do for built-ahead work.

**Priority order.** Safety and "no blind spots" first, then control on screen, then access, then hardening. Each developer has one item at a time; the next item starts when a developer frees up.

| Priority | Story | Points (Dev + Test) | Dev / Test | Tasks | State |
|---|---|---|---|---|---|
| 1 | RH-4 #420 Neighbours tell the core about re-homing | 3 + 2 = 5 | Gorge / Srinivas | #422, #423 | in development |
| 2 | Task #394 (RH-1 follow-on): keep track IDs across a re-home | (part of RH-1's 8) | Shawm / Srinivas | — | in development |
| 3 | RH-3 #374 Return home | 3 + 2 = 5 | Shawm / Srinivas | #424, #425 | after #394 |
| 4 | C-6 #377 Isolated co-sign on the console | 3 + 2 = 5 | Mohammed / Biju | #426, #427 | in development |
| 5 | A-11 #379 Roles and attributes beyond operators | 5 + 3 = 8 | Jerald / AshokK | #428, #429 | in development |
| 6 | C-4 #375 Declutter filters | 3 + 2 = 5 | Ashok / Biju | #430, #431 | in development |
| 7 | HZ-5 #384 HSM failure | 3 + 2 = 5 | next free developer | at pull-in | queued |
| 8 | HZ-4 #383 The standby carries full load | 2 + 1 = 3 | next free developer | at pull-in | queued |
| 9 | SP-6 #386 Spike: air-gapped release and staged rollout | 2 + 1 = 3 | next free developer | at pull-in | queued |
| 10 | RH-5 #421 Second witness before re-homing | 3 + 2 = 5 | next free developer | at pull-in | after RH-4, and one refinement question |
| 11 | HZ-3 #381 Insider with valid credentials | 5 + 3 = 8 | next free developer | at pull-in | after A-11 (planned Sprint 10) |

**Pulled-in total:** 54 points if all eleven items finish (49 without HZ-3).

**Also in the backlog:**
- New stories from the PO's RH-2 decisions (Dec 3): RH-4 #420 and RH-5 #421.
- SP-5's 7 proposed stories (FD-1 to FD-7, 42 points), to be refined before Dec 8.
- Bugs #408 (node-health flake) and #415 (possible unapproved failback).

**After the pull-in:** evaluate velocity (Sprint 8 committed 42; planning velocity 43.4) and adjust Sprint 9 planning, as the PO asked.

## Review: what was delivered

**Closed Dec 6, 2026 (day 5 of 10), Product Owner decision.** Committed **42**, delivered **89** points in 18 stories. RH-3 (#374, 5 points) was merged and then reverted (#543, below); it carries to Sprint 9.

| | Stories | Points |
|---|---|---|
| Committed and delivered | CORE-5, CORE-6, RH-1, RH-2, C-5, C-7, HZ-1, HZ-2, SP-5 | 42 |
| Pulled in and delivered (planned Sprint 9 or 10) | RH-4, C-6, A-11, C-4, HZ-5, HZ-4, SP-6, RH-5, HZ-3 | 47 |
| Carried to Sprint 9 | RH-3 (#374) | 5 |
| **Delivered** | **18** | **89** |

**Sprint goal: met.** A site that loses both edges keeps its sensors on a neighbour within 2 s (RH-1, RH-2, RH-4, RH-5) or every console shows NO COVERAGE within 1 s (CORE-6). Failback (CORE-5) completes core failover, and supervisors fail over and back from the console (C-7). Operators sign in and always see CONTROL or VIEW ONLY (C-5); declutter (C-4) and the isolated co-sign (C-6) are on the console.

**Velocity:** Sprints 0–8 delivered 36, 31, 31, 55, 46, 49, 51, 124, 89. Planning average stays 43.4 (committed points); the last two sprints delivered about twice what they committed.

**Also in the sprint:**
- The repo went public (Dec 6) so CI is no longer limited to 2,000 free minutes a month.
- Spikes SP-5 and SP-6 became stories FD-1 to FD-7 and RL-1 to RL-7 (Ready, Sprints 9–10).
- Refinement for Sprints 11–18 in 3 program increments (#482), stories #483–#542, including Epic 10 CDR (#539–#542).
- Blueprint updated for FD-1 (track schema v3 with an `iff` block) and FR-1.1 (feeds now ingested).
- Found: #465 (C-4 declutter hidden under the C-6 co-sign panel, by Biju), #466 (flaky failback test TC-4.3-08; spike SP-7 #467).

**Main broken, then reverted.** #450 (RH-3) merged with main red: rust-ci failed at Formatting, which hid that `nexus-edge --features harness` no longer compiled (25 errors in `services/edge/src/rehome.rs`). The branch was behind main, and bringing main in hit conflicts in 13 files; the resolution dropped parts of RH-3. Reverted by #543 (PO decision, Dec 6).

## Retrospective

**Went well**
- 89 points against 42 committed; the sprint goal was met by day 2 and the team kept pulling by priority.
- Testers found real defects before release (#465 by Biju; the #466 race).
- Every Product Owner decision is on its issue, and refinement stayed two sprints ahead.

**Did not go well**
- PRs were merged before all checks finished (#447, #433), and #450 was merged with rust-ci red.
- A failing format check stopped the job before build and test, so a compile failure went unseen.
- Long-lived branches (RH-3) fell behind main and produced a 13-file merge.
- CI minutes ran out mid-sprint until the repo went public.

**Actions for Sprint 9**

| # | Action | Owner |
|---|---|---|
| 1 | Merge only when every check is green; make rust-ci a required check on main | Wendell (PO) |
| 2 | rust-ci runs build, clippy and test even when Formatting fails, so one failure never hides another | Gorge |
| 3 | Merge main into an open branch at least daily; a branch more than 2 days behind is rebased before review | All devs |
| 4 | Before opening a PR touching the edge: `cargo check -p nexus-edge --features harness --all-targets` | All devs |
| 5 | RH-3 redone on current main by Shawm and Jerald, first in Sprint 9 | Shawm, Jerald |
| 6 | Carried: decide on automating parent status on the board (open since Sprint 1) | Wendell (PO) |
