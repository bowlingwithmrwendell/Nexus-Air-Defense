# Sprint 7 — Planning, Review and Retrospective

**Sprint:** 7 (from tested system to live operation) · **Dates:** Nov 29 – Dec 12, 2026 (Sprint 6 closed early, Nov 29) · **Status:** CLOSED EARLY on Dec 2 when the Product Owner merges this review · 48 of 48 committed, plus 76 built ahead of plan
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

*Drafted from the sprint record on Dec 2 for the Product Owner to review. The sprint closes when this is merged.*

**Sprint goal: met.** Live radar and ADS-B reach the shipped edge, travel the bus to the core, and each edge holds 750 tracks:
- **Live feeds into the edge.** Each sensor is bound to its source. Unknown sources and malformed datagrams are refused and counted.
- **Operational and training modes** come from signed configuration and never mix.
- **The shipped edge and core** carry sealed tracks over mTLS NATS; harness stand-ins are no longer the only path.
- **Scale meets the new figures:** 750 per edge, 7,500 system-wide, and core intake at 7,500 without falling behind.

### Committed (48 points, all done by Dec 1)

| Story | What it delivered | Points | PR |
|---|---|---|---|
| OP-1 (#294) | Mode from signed configuration, audited at every start; operational refuses SIM-flagged reports; training never connects to the operational picture (ADR-013) | 5 | #321 |
| LF-1 (#297) | Live radar (CAT048) and ADS-B (CAT021) over UDP; each sensor bound to one source; other sources and malformed datagrams refused and counted | 8 | #322 |
| LF-2 (#301) | Per-sensor rate, longest gap and delay; LATE or THIN raised once as a Caution, cleared once when restored; on the console | 3 | #327 |
| WIRE-1 (#303) | `crates/uplink`: the shipped edge and core on the bus, mTLS only; the core refuses an envelope on another edge's subject (ADR-014) | 8 | #324 |
| WIRE-2 (#307) | Aerodrome bundles resent with backoff until each edge confirms; edges that never confirm are named once | 3 | #325 |
| SC-1 (#309) | `RATED_TRACKS` 750, kept equal to the 72-hour buffer sizing; ten edges carry 7,500 | 8 | #323 |
| SC-2 (#313) | Core intake at 7,500: one sealed batch per edge update, every N-4 check still run on every track (ADR-015) | 5 | #329 |
| G-5 (#56) | `crates/model-governance` and the model card template, lifecycle and failover rule | 5 | #326 |
| SP-3 (#316) | Predictive model spike: methods, synthetic data plan, air-gapped running, G-5 applied; decisions approved Nov 29 (#328) | 3 | #328 |

### Built ahead of plan (76 points)

With the committed work done by day 3, the team carried on into the refined Sprint 8–10 backlog (#330). Under the Product Owner's rule of Dec 2, each story is recorded in the sprint it was **delivered**, with the sprint it was **planned** for noted on its card.

| Story | Planned for | Points | PR |
|---|---|---|---|
| SP-4 Core state store spike (#352) | Sprint 8 | 3 | #331 |
| PM-1 Trajectory extrapolation at the edge (#353) | Sprint 8 | 5 | #336 |
| PM-2 Incursion vectors (#354) | Sprint 8 | 5 | #338 |
| PM-3 Manoeuvre scenarios and evidence (#355) | Sprint 8 | 3 | #337 |
| PM-4 Node-degradation generator (#356) | Sprint 8 | 3 | #333 |
| PM-5 Offline health-model training (#357) | Sprint 8 | 5 | #334 |
| PM-6 Health inference at the core (#358) | Sprint 8 | 5 | #335 |
| PM-7 Turning-flight prediction (#359) | Sprint 9 | 5 | #339 |
| CORE-1 Core state with no lost writes (#360) | Sprint 9 | 8 | #346 |
| CORE-2 Degraded-core rule (#361) | Sprint 9 | 5 | #342 |
| CORE-7 Third site (#362) | Sprints 9–10 | 5 | #343 |
| CORR-1 One system track per aircraft (#363) | Sprint 9 | 8 | #340 |
| CORE-3 Failover in ≤ 5 s, no outage at the screen (#364) | Sprint 10 | 8 | #344 |
| CORE-4 Corroborated predictive failover (#365) | Sprint 10 | 5 | #348 |
| G-6 NIST AI RMF and DoD mapping (#57, slack since Sprint 6) | Sprint 9 | 3 | #332 |
| **Total** | | **76** | |

CORE-4's result on real cores: a corroborated score of 0.86 failed over 30.06 s after the first evaluation, and core B served 131 ms later. An uncorroborated 0.9 held for 45 s gave no failover and exactly one Caution with "Fail over now".

### Output growth

| Sprint | Points (Dev + Test) | Say/Do |
|---|---|---|
| 0 | 36 | 100% |
| 1 | 31 | 100% |
| 2 | 31 | 94% |
| 3 | 55 | 100% |
| 4 | 46 | 100% |
| 5 | 49 | 100% |
| 6 | 51 | 100% |
| **7** | **48 committed + 76 built ahead = 124** | **100% (48 of 48)** |

```mermaid
xychart-beta
    title "Points completed per sprint (Dev + Test basis)"
    x-axis ["Sprint 0", "Sprint 1", "Sprint 2", "Sprint 3", "Sprint 4", "Sprint 5", "Sprint 6", "Sprint 7"]
    y-axis "Points" 0 --> 140
    bar [36, 31, 31, 55, 46, 49, 51, 124]
```

**Planning velocity stays at the committed figures.** The 76 points built ahead were refined and sized before work started, but they were not committed at planning. Averaging 124 in would plan Sprint 8 at about 53 points from one unusual sprint. The planning average uses Sprints 0–6 plus Sprint 7's committed 48: **43.4**.

### Measures

| Measure | Value |
|---|---|
| Points committed / completed | 48 / 48 (plus 76 built ahead) |
| Stories completed | 9 of 9 committed, plus 15 built ahead |
| Task sub-issues closed | 18 (#295–#319, Sprint 7 stories); 4 were left open after their stories closed and were closed on Dec 2 |
| Pull requests merged | 28 between Nov 29 and Dec 2 (#320–#348), including planning, refinement and 2 CI fixes |
| Pull requests closed without merging | 1 (#341, CORE-1: its work landed in the catch-up #346) |
| Direct commits to `main` | 0. Alert #254 (Nov 26) was a false alarm: its three commits came through #247. Closed by the Product Owner |
| Money spent | $0. #347 frees runner disk and allows 45 minutes for `rust-ci`, still inside the free minutes |

### Board record corrected on Dec 2

- **Story cards added** for the 15 built-ahead stories, in Sprint 7, with Dev, Test and Story points and Feature. **New sub-features:** 3.1 Predictive analytics (#349, done), 3.2 Core state and failover (#350), 3.3 System picture (#351).
- **CORE-5 (#366) and CORE-6 (#367)** are on the board as Ready for Development.
- **Closed because their work was done:** Sub-features 2.1, 2.2, 2.3, 3.1 and 4.1, and Feature 5.
- **Team labels** (`dev:`, `test:`, `po:`, `ba:`) on every issue, with one board view per person.

### Open items carried

| Item | Owner |
|---|---|
| Ready backlog fell to 10 points (CORE-5, CORE-6) against the two-sprint rule (about 85) | Sprint 8 refinement, in this PR |
| Board cards for the NAD epic (#36) and alert #290 still show In Development; #290 is closed | Product Owner, or the next board pass |
| Still open from Sprint 1: automate parent status on the board | Product Owner |
| Board snapshots for the ABK hero cards (no images this sprint) | Product Owner widens the window, or counts only |

## Retrospective

*Drafted from the sprint record for the Product Owner to review.*

### What went well

- **The committed work was done by day 3** (Dec 1), Say/Do 100% for the eighth sprint in a row.
- **The whole failover chain works on real cores:** state with no lost writes, the degraded rule, a third site, failover with no outage at the operator's screen, and corroborated predictive failover.
- **Predictions are in,** on synthetic data only, under the model card and lifecycle rules G-5 set first. G-5 landed before any model was built, as Sprint 6 required.
- **Spikes decided before builds:** SP-3 and SP-4 were answered on Nov 29, and every PM and CORE story was built to those decisions.
- **Cost stayed at $0,** with CI fixes kept inside the free tier.

### What to improve

| Observation | Effect | Action |
|---|---|---|
| 15 stories were built from the refinement document before they had story cards | The board showed nothing for 76 points of work until Dec 2 | Create the story card, with its sprint, before a branch opens, even when building ahead |
| Delivery outran refinement: about 98 ready points fell to 10 in three days | Sprint 8 had no plan until this review | Refine again as soon as the ready backlog falls below two sprints, not only at the midpoint. Built-ahead work counts against the buffer |
| Four tasks stayed open after their stories closed | "In Development" showed work that was finished | Close tasks with their story; the Sprint 1 item on automating parent status still applies |
| Team labels were dealt in turn by story count | Sprint 7 dev load ran from 9 points (Shawm) to 19 (Ashok) | Assign by points from Sprint 8 |
| CORE-1 to CORE-3, PM-2/3/5/6/7 and CORR-1 were stacked branches, landed in one catch-up PR (#346); #341 closed unmerged | One large merge, and harder review per story | Keep stacks short; one story, one PR, merged in order |

### Actions for Sprint 8

1. Test every story against the real thing it depends on (kept).
2. Tests that start a server use `nexus-test-net`, wait for the subscription, and are run 20 times before the PR opens (kept).
3. Push work in progress to its branch after every step (kept).
4. One session owns the sprint; check open branches and PRs before starting work (kept).
5. Record each Product Owner decision on its issue (kept).
6. Timing and capacity tests run on a release build (kept).
7. **New:** no branch without a story card in the current sprint.
8. **New:** refine as soon as the ready backlog falls below two sprints.
9. **New:** assign dev and test by points, not by count.
10. Still open from Sprint 1: decide on automating parent status on the board.
