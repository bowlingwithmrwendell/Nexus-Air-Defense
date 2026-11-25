# Sprint 3 — Planning, Review and Retrospective

**Sprint:** 3 (Secure Operator Access: isolated-mode access) · **Dates:** Nov 24 – Dec 7, 2026 (Sprint 2 closed early, Nov 24. **Closed early, Nov 24**: all committed work Done) · **Status:** CLOSED
**Product Owner / Scrum Master:** Wendell Killette · **Board:** Nexus Air Defense — Delivery · **Planned:** Nov 24, 2026

> **Closed early (Product Owner, Nov 24).** All 55 committed points are Done and merged (Review: #167). Sprint 4 runs **Nov 24 – Dec 7, 2026**; see `sprint-4.md`. Nothing carries over.

## Sprint goal

**An isolated edge is safe to operate.** On islanding every session drops to read-only without slowing the track display. Control comes back only through the operator's card plus an on-site supervisor's co-sign. On reconnect, verified revocations come first. Every access event is written to the WORM security log.

**MVP increment:** Sprint 2 taught the edge to know when it is cut off. Sprint 3 makes being cut off safe: who can see, who can act, and what happens when the link comes back.

## Scope (Product Owner decision: all eight candidates, 55 points)

| Story | Points (Dev + Test) | Tasks | Branch | Depends on |
|---|---|---|---|---|
| SP-1 Aerodrome data spike (#93) — carried from Sprint 2 | 2 | #117 | `sp1-blueprint-fr-1-4` | Google Doc master updated first |
| A-3 Every session drops to read-only within 100 ms of islanding (#34) | 5 + 3 = 8 | #137, #138, #139 | `a3-readonly-on-islanding` | E-4 (done) |
| A-8 Sessions stay read-only until the operator signs in again (#35) | 2 + 1 = 3 | #140, #141 | `a8-readonly-until-signin` | A-3 |
| A-4 Read-only never blocks the track display (≥ 10 Hz) (#26) | 2 + 1 = 3 | #142, #143 | `a4-display-never-blocked` | A-3 |
| A-5a Two-person co-sign checked by the edge key store (#27) | 8 + 5 = 13 | #144, #145, #146, #147 | `a5a-two-person-cosign` | A-3 |
| A-5b Isolated control grant: expiry, renewal and audit (#65) | 3 + 2 = 5 | #148, #149, #150 | `a5b-grant-expiry` | A-5a |
| A-7a On reconnect: verified revocations first, then replay (#29) | 5 + 8 = 13 | #151, #152, #153 | `a7a-revocations-first` | A-6, E-4 (done), A-3 |
| A-9 Every access event written to the WORM security log (#30) | 5 + 3 = 8 | #154, #155, #156 | `a9-worm-log` | ADR-004 (accepted) |
| **Total** | **55** | **20 new tasks + #117** | | |

### Capacity

| | Points |
|---|---|
| Committed | 55 |
| Points completed in past sprints | Sprint 0: 36 · Sprint 1: 26 · Sprint 2: 31 |
| Risk | Committed is well above past sprints. Product Owner chose to keep all eight items (Nov 24). |

> **Points basis.** Each story's estimate is "Dev + Test = total". This sprint counts the **total**, as A-6 did in Sprint 2. Earlier records are mixed: A-1a was counted at its Dev figure (8 of 13) in Sprint 1. Compare velocity across sprints with that in mind.

### Build order

```
 week 1:  A-3 (session table, read-only on islanding) ──► A-8, A-4
          A-9 (WORM log) in parallel: no shared code with A-3
 week 2:  A-5a (co-sign) ──► A-5b (expiry, renewal)
          A-7a (revocations first on rejoin)
 any time: SP-1 #117 once the Google Doc master has FR-1.4
```

Merge order when PRs overlap (Sprint 1 action): A-3 before A-8, A-4, A-5a and A-7a; A-5a before A-5b. A-9 merges whenever it is ready.

### Definition of Ready

All eight items have acceptance criteria, estimates and their dependencies met or inside this sprint. Notes:
- **A-4:** tracking is not built yet (Feature 2). A-4 proves the track feed is independent of session state; the ≥ 10 Hz harness check skips with a named reason until a track source exists.
- **SP-1 #117:** waits on the Product Owner adding FR-1.4 (and the 4.1 and FR-3.3 clarifications) to the Google Doc master.

## Carried from the Sprint 2 retrospective

1. Finish #117: the Google Doc master first, then `Architecture.MD`.
2. A decision PR stays open until the Product Owner ticks its boxes.
3. Harness acceptance criteria say "pass, or skip with a named reason" where they depend on later stories.
4. Still open from Sprint 1: decide on automating parent status on the board.

## Review: what was delivered

**Sprint goal: met.** An isolated edge is safe to operate. On a cut, every session goes view-only at once and the display keeps running; control comes back only through the two-person co-sign; on reconnect, verified revocations come first; every access event is in the tamper-proof log.

| Story | What it delivered | Points | PR |
|---|---|---|---|
| A-3 (#34) | On a cut, every console session goes view-only and remote sessions and API tokens end, in the same tick. **Also:** the edge now checks core sign-in tokens itself (the Sprint 2 gap, see the correction in `sprint-2.md`) | 8 | #158 |
| A-8 (#35) | After the link returns, sessions stay view-only until a new sign-in at the core; old tokens, pre-cut tokens and other people's sign-ins restore nothing | 3 | #160 |
| A-4 (#26) | The console display runs on its own thread and lock; read-only and islanding cannot slow it (tracks arrive with Feature 2) | 3 | #165 |
| A-5a (#27) | Control while cut off needs the operator's card and an on-site supervisor's card, both checked by the core's card check; grant ≤ 15 min, signed in the edge key store | 13 | #161 |
| A-5b (#65) | Grants end on time, renew only with both people again, are audited with both names, and are flagged for review on reconnect | 5 | #163 |
| A-7a (#29) | On reconnect, no remote session or telemetry replay until a revocation list signed after the cut is applied; anything a revoked person did while cut off is flagged with a P1 | 13 | #162 |
| A-9 (#30) | Tamper-proof security log: hash chain, key-store-signed checkpoints, append-only stream, core mirror kept 3 years; every edge access event written to it | 8 | #159, #164 |
| SP-1 (#93) | Spike finished: FR-1.4 and three clarifications in the blueprint, Google Doc master first | 2 | #166 |

### Demo (live, against the real edge service)

`python -m nexus_harness.demo_sprint3` drives the edge service through the sprint goal and checks each step. It now runs in CI on every pull request. Run of Nov 24 (`test-harness/evidence/demos/sprint-3-demo.txt`, `.json`):

| Step | Measured |
|---|---|
| 1. Normal operation | site and remote sign-ins ALLOW; site control ALLOW |
| 2. Link cut | edge isolated in **4 ms**, sessions view-only in **4 ms** (limit 100 ms); remote session ended |
| 3. No unverified control | control DENY (`SESSION_READ_ONLY`); new sign-in DENY (`NO_CACHED_LOGIN`) |
| 4. Seeing never stops | display **20.0 → 19.9** updates per second through the cut (floor 10) |
| 5. Link back | rejoined after **~205 ms** of steady link; still view-only, control DENY |
| 6. Fresh sign-in | ALLOW, recorded as `SESSION_REAUTHENTICATED`; control ALLOW |
| 7. Security log | **10 of 10** audit events in the log; 2 signed checkpoints; whole log verified |

The demo was itself tested: with the read-only switch broken on purpose, it failed 3 of 7 steps and exited with an error.

### Output growth

All four sprints on **one basis** (each story's full Dev + Test estimate):

```mermaid
xychart-beta
    title "Points completed per sprint (Dev + Test basis)"
    x-axis ["Sprint 0", "Sprint 1", "Sprint 2", "Sprint 3"]
    y-axis "Points" 0 --> 60
    bar [36, 31, 31, 55]
```

| Sprint | Recorded at close | Same basis | Say/Do |
|---|---|---|---|
| 0 | 36 | 36 | 100% (36 of 36) |
| 1 | 26 | **31** (restated, see below) | 100% (26 of 26 as committed) |
| 2 | 31 | 31 | 94% (31 of 33; SP-1 carried) |
| **3** | **55** | **55** | **100% (55 of 55)** |

| Sprint 3 compared with | Points | Sprint 3 is |
|---|---|---|
| Average of Sprints 0–2 (same basis) | 32.7 | **168%** (about 1.7×) |
| Sprint 2 | 31 | 177% |
| Best before (Sprint 0) | 36 | 153% |

### Estimate accuracy

| Finding | Effect | Action |
|---|---|---|
| Sprint 1 counted A-1a at its Dev figure (8) instead of its full estimate (13) | Sprint 1 velocity understated: 26 recorded, 31 on the same basis | Restated with a visible note in `sprint-1.md`. Velocity is always the full Dev + Test estimate |
| The Sprint 3 proposal added Dev figures only (32 instead of 55) | Caught at planning, before any commitment | Correction note in `sprint-2.md`; planning sums the full estimate |
| A-3 absorbed unplanned work: the edge token check missing since Sprint 2 | A-3's 8 points covered more than its stories said | Refinement question for every story: "does the path it relies on exist yet?" |
| A-5a and A-7a are proven in code, but TC-G-01 does not yet run through the real edge service | Acceptance met at code level; services-level evidence still open | Sprint 4 candidate (below) |
| A-1c and R-1 … R-6 carry a total only (no Dev + Test split) | Can't tell if they are on the same basis | Confirm each split at Sprint 4 Planning |

### Measures

| Measure | Value |
|---|---|
| Points committed / completed | 55 / 55 |
| Stories completed | 8 of 8 |
| Task sub-issues closed | 21 (#137–#156, #117) |
| Pull requests merged for sprint stories | 9 (#158–#166), every check green at merge |
| Rust tests at close | 195 (Sprint 2: 142) |
| Harness against the real services | 48 pass; the rest skip with a named reason (no fakes) |
| Planted bugs (tests of the tests) | 34 planted; 32 caught; 2 survived because they removed a duplicate safeguard. 5 first-pass survivors led to new tests or code |
| Records corrected in the open | 2 (Sprint 2 goal "partly met"; Sprint 3 proposal 32 → 55) |
| Direct commits to `main` | 0 |
| Money spent | $0 |
| Access rules loosened | 0 |

## Retrospective

*Drafted from the sprint record. The Product Owner closed the sprint on Nov 24 with this retrospective as written (no edits).*

### What went well

- All eight items done, Say/Do 100%, on the biggest commitment so far.
- Every story shipped with tests that were themselves tested: bugs planted on purpose, and the tests had to catch them. Where they didn't, we added the test.
- Honest records: a wrong Sprint 2 claim and a wrong Sprint 3 estimate were both found and corrected in the open.
- The demo is a real acceptance check, measured live, and now runs on every pull request.

### What to improve

| Observation | Effect | Action |
|---|---|---|
| Stacked PRs (A-8 → A-5a → A-7a; A-5b → A-9 part 2) and parallel edits to the same files | Two merge-conflict fixes (#159, #164) | State merge order in each PR (done); keep stacks short |
| Blueprint update took several round trips: Claude's Google account can only view the doc, and paste instructions were ambiguous | SP-1 finished last; two lines briefly lost text in the Doc | Share the Doc with the Claude-linked account as Editor, or give full-line paste text (done at the end) |
| Review and merge time, not build time, set the pace | Work waited on approvals | Keep PRs small; batch review windows |
| A PR got `approved` while still a draft | Draft status stopped an early merge, as designed | Keep drafts for anything that waits on an outside step |

### Actions for Sprint 4

1. Velocity and planning always use the full Dev + Test estimate.
2. Refinement asks of every story: "does the path it relies on exist yet?"
3. Confirm Dev + Test splits for A-1c and R-1 … R-6 at planning.
4. Still open from Sprint 1: decide on automating parent status on the board.

## Sprint 4 (proposed, for Sprint Planning)

> **Planned Nov 24.** The Product Owner chose the "prove the isolated site" scope (46 points). The committed plan is in `sprint-4.md`; this section is kept as proposed.

**Proposed goal (Product Owner to set):** an isolated site is proven end to end. The co-sign and reconnect paths run through the real edge service, the edge writes its log to the append-only stream, and breach containment works.

| Candidate | Points | Why now |
|---|---|---|
| Services-level TC-G-01: test cards for the harness without putting the test CA in the edge | to estimate | Closes the Sprint 3 evidence gap |
| Edge service on the message bus: log entries to the append-only stream | to estimate | In the field the log must leave memory |
| Revocation lists that outlast a 72 h isolation | to estimate | Long isolations otherwise refuse every co-sign (fail closed) |
| A-7b Review of actions by a credential revoked while isolated (#64) | 5 | A-7a and A-5b already raise the flags |
| A-10 Breach containment: revoke, isolate, P1 (#31) | 13 | Builds on A-6, A-7a, A-9 |
| A-1c Deploy the sign-in stack from code (#127) | 5 | Spike scripts exist |
| R-1 … R-6 Aerodrome data (#128–#133) | 23 | SP-1 done |

Suggested commitment: **45–55 points** on the Dev + Test basis, Say/Do 100% as the measure we protect.
