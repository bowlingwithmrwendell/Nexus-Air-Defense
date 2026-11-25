# Sprint 5 — Planning, Review and Retrospective

**Sprint:** 5 (Edge Sensing begins: live tracks on screen) · **Dates:** Nov 26 – Dec 9, 2026 (Sprint 4 closed early, Nov 25) · **Status:** IN PROGRESS
**Product Owner / Scrum Master:** Wendell Killette · **Board:** Nexus Air Defense — Delivery · **Planned:** Nov 25, 2026

## Sprint goal

**Live tracks on screen, aerodrome data safely in.** Simulated radar and ADS-B reach the edge in ASTERIX, become Kalman tracks, and draw on the operator console at 10 Hz or more, still running in VIEW ONLY when the link is cut. Tracks reach the core signed and encrypted. FAA aerodrome data crosses the air gap only through a signed, two-person import and reaches the edges.

**MVP increment:** Feature 1 (Secure Operator Access) is closed. Sprint 5 starts Feature 2 (Edge Sensing) and the console (Feature 4), and carries the aerodrome register from R-1 to the core and edges.

## Scope (Product Owner decision: as proposed, 49 points)

| Story | Points (Dev + Test) | Tasks | Branch | Depends on |
|---|---|---|---|---|
| SP-2 Spike: ASTERIX sensor input (#202) | 1 + 1 = 2 | #217, #218 | `sp2-asterix` | — |
| N-1 Ingest radar and ADS-B at the edge (#203) | 3 + 2 = 5 | #219, #220 | `n1-ingest` | SP-2 |
| N-2 Kalman tracking at the edge (#204) | 5 + 3 = 8 | #221, #222, #223 | `n2-kalman` | N-1 |
| N-4 Signed, encrypted track messages to the core (#206) | 3 + 2 = 5 | #224, #225 | `n4-track-messages` | N-2, E-2 |
| N-10 Edge health messages (#212) | 2 + 1 = 3 | #226, #227 | `n10-health` | — |
| C-1 Console shell (#213) | 3 + 2 = 5 | #228, #229 | `c1-console-shell` | — |
| C-2 Live track display ≥ 10 Hz (#214) | 5 + 3 = 8 | #230, #231 | `c2-track-display` | C-1 (N-2 for live tracks) |
| R-2 Signed two-person import at the core (#129) | 3 + 2 = 5 | #232, #233 | `r2-signed-import` | R-1 (done) |
| R-3 Push to edges; Caution when the cycle expires (#130) | 2 + 1 = 3 | #234, #235 | `r3-push-to-edges` | R-2 |
| G-3 Named human approver for every AI-assisted merge (#54) | 1 + 1 = 2 | #236 | `g3-named-approver` | — |
| G-4 AI tool data boundary and secret scanning (#55) | 2 + 1 = 3 | #237, #238 | `g4-data-boundary` | — |
| **Total** | **49** | **22 tasks** | | |

**Unplanned, outside the 49 (Product Owner, 2026-11-25):** bug #216, the edge sometimes raising no read-only event after a cut (intermittent CI failure). Investigated first.

**Next (Sprint 6, refined in #198):** N-3, N-5, N-6, N-7, N-8, N-9, C-3, R-4, R-5, R-6 (51 points); slack G-5, G-6 (8).

### Capacity

| | Points |
|---|---|
| Committed | 49 |
| Completed in past sprints (Dev + Test basis) | 36 · 31 · 31 · 55 · 46 |
| Average of all five | 39.8 |
| Range set by the Product Owner for Sprints 5 and 6 | about 50 each |

> **Points basis.** Every estimate is Dev + Test, and velocity counts the full figure. Estimates for SP-2, N-1 to N-10 and C-1 to C-3 were proposed by Claude and approved by the Product Owner at refinement (#198). R-2 and R-3 splits recorded at this planning (Sprint 3 action 3).

### Build order

```text
 week 1:  bug #216 (investigate first)
          SP-2 (ASTERIX) ──► N-1 (ingest) ──► N-2 (Kalman) ──► N-4 (signed, encrypted to core)
          C-1 (console shell) ──► C-2 (track display; simulator tracks until N-2)
          R-2 (signed import) ──► R-3 (push to edges)
          N-10, G-3, G-4 any time: no shared code with the rest
 week 2:  N-2 finishes ──► C-2 switches to live tracks ──► Sprint Review demo
```

Merge order when PRs overlap: SP-2 before N-1 (decoder); N-2 before N-4 (track output); C-1 before C-2. Keep stacks short.

### Definition of Ready

All eleven stories have acceptance criteria with failure cases, test IDs, Dev + Test estimates, an AI governance line, and no open questions: the Product Owner decided ASTERIX input, the console building blocks (plain TypeScript and canvas) and the hierarchy at refinement (#198). Notes:
- **No real sensor data** anywhere: every sensor feed comes from the simulator's seeded scenarios (G-2 R-3).
- **Read-only and co-sign rules are unchanged:** the console offers no control without a verified session.
- **C-2** draws simulator tracks until N-2 lands, then switches to live edge tracks.

## Carried from the Sprint 4 retrospective

1. Test every story against the real thing it depends on (running service, real database, real file), not only unit tests.
2. Deploy and integration workflows print secret-free diagnostics on failure from the first run.
3. Sprint totals in any status come from this file.
4. A story moves to In Development when its branch opens.
5. Still open from Sprint 1: decide on automating parent status on the board.

## Review: what was delivered

*To be written at the Sprint 5 Review.*

## Retrospective

*To be written at the Sprint 5 Retrospective.*
