# Sprint 7 — Planning, Review and Retrospective

**Sprint:** 7 (from tested system to live operation) · **Dates:** Nov 29 – Dec 12, 2026 (Sprint 6 closed early, Nov 29) · **Status:** PLANNED
**Product Owner / Scrum Master:** Wendell Killette · **Board:** Nexus Air Defense — Delivery · **Planned:** Nov 29, 2026

## Sprint goal

**From tested system to live operation:** live radar and ADS-B reach the shipped edge, travel the bus to the core, and each edge holds 750 tracks.

**MVP increment:** Sprints 5 and 6 proved the edge against the simulator, using harness stand-ins. Sprint 7 makes the shipped binaries carry live feeds end to end:
- **Live feeds into the edge,** each sensor bound to its source.
- **Operational and training modes** kept apart.
- **Sealed tracks on the real bus** to the core.
- **Scale set to the new figures:** 5,500 baseline, 7,500 maximum, 750 per edge.

It also lays the governance ground (G-5) and the spike (SP-3) for predictive models.

## Scope (Product Owner decision, 2026-11-29: go, as proposed, 48 points)

| Story | Points (Dev + Test) | Tasks | Depends on |
|---|---|---|---|
| OP-1 Operational and training modes, never mixed (#294) | 3 + 2 = 5 | #295, #296 | N-1, N-4 (done) |
| LF-1 Live radar and ADS-B feeds over the site network (#297) | 5 + 3 = 8 | #298, #299, #300 | N-1 (done) |
| LF-2 Sensor feed health: rate, gaps and delay per sensor (#301) | 2 + 1 = 3 | #302 | LF-1, C-3 (done) |
| WIRE-1 Production edge and core on the bus (#303) | 5 + 3 = 8 | #304, #305, #306 | N-4, N-6 (done) |
| WIRE-2 Aerodrome bundles resent until each edge confirms (#307) | 2 + 1 = 3 | #308 | R-3 (done) |
| SC-1 750 tracks per edge in parallel, 7,500 system-wide (#309) | 5 + 3 = 8 | #310, #311, #312 | N-9 (done) |
| SC-2 Core intake at 7,500 tracks (#313) | 3 + 2 = 5 | #314, #315 | WIRE-1 |
| G-5 Model card, explainability and lifecycle (#56, carried slack) | 3 + 2 = 5 | #318, #319 | — |
| SP-3 Spike: predictive model approach (#316) | 2 + 1 = 3 | #317 | G-5 |
| **Total** | **48** | **18 tasks** | |

Parents: OP-1, LF-1, LF-2, WIRE-1, WIRE-2 and SC-1 are under Sub-feature 2.1 (#195). SC-2 and SP-3 are under Feature 3 (#12). G-5 stays under Feature 5 (#51).

### Capacity

| | Points |
|---|---|
| Committed | 48 |
| Completed in past sprints (Dev + Test basis) | 36 · 31 · 31 · 55 · 46 · 49 · 51 |
| Average of all seven | 42.7 |

### Build order

```text
 week 1:  OP-1 (modes)            LF-1 (live feeds) ──► LF-2 (feed health)
          WIRE-1 (shipped edge and core on the bus) ──► SC-2 (core intake at 7,500)
          SC-1 (750 per edge)     WIRE-2 (bundles resent)
          G-5 (model card, lifecycle) ──► SP-3 (spike)
 week 2:  SC-2 and the scale runs on the finished path ──► Sprint Review demo
```

Merge order when PRs overlap: LF-1 before LF-2, WIRE-1 before SC-2, G-5 before SP-3. Everything else can merge in any order.

### Definition of Ready

All nine stories have acceptance criteria with failure cases, Dev + Test estimates, an AI governance line, and no open questions. The Product Owner answered the three refinement questions on 2026-11-29; each answer is written into its story:

| Question (refinement, #281) | Product Owner answer, 2026-11-29 | Where it applies |
|---|---|---|
| Update the test plan's 5,000 tracks for the new baseline and maximum? | **Yes, draft it.** The draft is below, for the master first | SC-1, SC-2; mirrored to the catalog and `targets.yaml` after the master |
| OP-1: mark TRAINING tracks in the message, or never connect training nodes? | **Never connect.** Separate keys and network; no new track-message version | OP-1 (#294) |
| LF-1: a specific legacy interface or latency figure? | **Keep 50 ms**, the existing edge budget | LF-1 (#297) |

- **No real sensor data** anywhere. Live feeds are built and tested with synthetic streams over real sockets (G-2 R-3, G-4). The first run against real sensors is done by people on site.

## Test plan change (draft for the master, then mirrored)

The Failover & Resilience Test Plan's master copy changes first. The repo's `test-harness/catalog/test_catalog.yaml` and `test-harness/config/targets.yaml` are mirrored only after that, in SC-1. Six cases name 5,000 tracks, and one ramps past them.

*Correction:* the refinement (#281) listed TC-4.2-04. The case that names 5,000 tracks is **TC-4.2-05** (state continuity). TC-4.2-04 has no track count.

| Case | Before | After |
|---|---|---|
| TC-4.2-05 State continuity | With 5,000 tracks live, snapshot all track IDs and states | With **5,500** tracks live (the baseline), snapshot all track IDs and states |
| TC-S-01 Sustained baseline | Replay 5,000 concurrent tracks for 8 h | Replay **5,500** concurrent tracks for 8 h |
| TC-S-02 Failover at baseline | With 5,000 tracks live, run TC-4.1-01, TC-4.2-01 and TC-4.3-01 in turn | With **5,500** tracks live, run … in turn |
| TC-S-04 Islanded edge capacity | Isolate an edge node carrying its share of 5,000 tracks | Isolate an edge node carrying **750 tracks** (its rated share) |
| TC-S-05 Overload | Ramp to 6,000 tracks and hold 10 min, ramp to 10,000 and hold 10 min | Ramp to **8,250** (110% of the 7,500 maximum) and hold 10 min, ramp to 10,000 and hold 10 min |
| TC-S-06 Replay surge | Restore the link while 5,000 live tracks continue | Restore the link while **5,500** live tracks continue |
| TC-S-08 72-hour buffer at baseline | Run TC-4.1-08 at the node's share of 5,000 tracks | Run TC-4.1-08 at **750 tracks per node** |

Plan text for Section 3.4's header line:
> Before: All load runs use the 5,000-track US standard baseline.
> After: All load runs use the **5,500-track US standard baseline** (the FAA's count of aircraft at peak operational times). Maximum cases use **7,500** system-wide, **750 per edge**.

## Working agreement (Product Owner, 2026-11-29)

**The backlog always holds at least two sprints of refined, ready work**, about 85 points at the 42.7 average. Ready means it meets the Definition of Ready and is on the board as stories.
- When a sprint is planned, the next sprint's refinement is done before the current sprint's midpoint.
- Backlog health is reported at each Review.

On Nov 29 the backlog holds one sprint: Sprint 7, 48 points. **Sprint 8 refinement comes next.** Its largest gap is Feature 3, Command Core & Failover (#12), which has no stories yet.

## Carried from the Sprint 6 retrospective

1. Test every story against the real thing it depends on.
2. Tests that start a server use `nexus-test-net`, wait for the subscription, and are run 20 times before the PR opens.
3. Push work in progress to its branch after every step; nothing lives only on one machine.
4. One session owns the sprint; check open branches and PRs before starting work.
5. Record each Product Owner decision on its issue.
6. Timing and capacity tests run on a release build.
7. Planted bugs run in a throwaway copy with its own build folder.
8. Still open from Sprint 1: decide on automating parent status on the board.

## Review: what was delivered

*To be written at the Sprint 7 Review.*

## Retrospective

*To be written at the Sprint 7 Retrospective.*
