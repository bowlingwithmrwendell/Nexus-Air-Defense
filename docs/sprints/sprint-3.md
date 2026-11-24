# Sprint 3 — Planning

**Sprint:** 3 (Secure Operator Access: isolated-mode access) · **Dates:** Nov 24 – Dec 7, 2026 (Sprint 2 closed early, Nov 24) · **Status:** IN PROGRESS
**Product Owner / Scrum Master:** Wendell Killette · **Board:** Nexus Air Defense — Delivery · **Planned:** Nov 24, 2026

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
