# Sprint 6 — Planning, Review and Retrospective

**Sprint:** 6 (Edge Sensing: islanding, failover, spoofing, alerts) · **Dates:** Nov 28 – Dec 11, 2026 (Sprint 5 closed early, Nov 27) · **Status:** CLOSED (Nov 29) · 51 of 51 · Product Owner merged the review and retrospective as written (#293)
**Product Owner / Scrum Master:** Wendell Killette · **Board:** Nexus Air Defense — Delivery · **Planned:** Nov 27, 2026

## Sprint goal

**The edge rides out a long cut and a failed host.** Spoofed or faulty sensor data is flagged without moving a track. While cut off, 72 hours of tracks are kept encrypted and replayed in order on rejoin. A standby takes over within 150 ms when the primary fails, and the failed host is fenced until a person returns it. 5,000 tracks are proven at the edge. Operators get tiered alerts, and controlled airspace and airfields appear on the console.

**MVP increment:** Sprint 5 put live tracks on screen. Sprint 6 makes the edge dependable through the two things that break it in the field: a long isolation and a dead host. It finishes Sub-features 2.2 and 2.3 and the console's first slice (4.1), and completes the aerodrome data line (R-4 to R-6).

## Scope (Product Owner decision: as proposed, 51 points)

| Story | Points (Dev + Test) | Tasks | Branch | Depends on |
|---|---|---|---|---|
| N-3 Flag spoofed or faulty sensor data (#205) | 3 + 2 = 5 | #258, #259 | `n3-spoofed-data` | N-2 (done) |
| N-5 Encrypted 72-hour ring buffer while isolated (#207) | 5 + 3 = 8 | #260, #261, #262 | `n5-ring-buffer` | N-4 (done) |
| N-6 Chronological replay on rejoin (#208) | 3 + 2 = 5 | #263, #264 | `n6-replay` | N-5, A-7a (done) |
| N-7 N+1 standby takeover ≤ 150 ms (#209) | 5 + 3 = 8 | #265, #266, #267 | `n7-standby-takeover` | N-2 (done) |
| N-8 Fencing and controlled return (#210) | 3 + 2 = 5 | #268, #269 | `n8-fencing` | N-7 |
| N-9 5,000-track baseline at the edge (#211) | 3 + 2 = 5 | #270, #271 | `n9-5000-tracks` | N-2, N-4 (done) |
| C-3 Tiered alerts, single-action acknowledgment (#215) | 3 + 2 = 5 | #272, #273 | `c3-tiered-alerts` | C-1 (done) |
| R-4 Class B/C/D airspace polygons (#131) | 3 + 2 = 5 | #274, #275 | `r4-airspace` | R-2, R-3 (done) |
| R-5 IATA display labels from OurAirports (#132) | 1 + 1 = 2 | #276 | `r5-iata-labels` | R-1 (done) |
| R-6 Console airfield layer and "near KDFW" labels (#133) | 2 + 1 = 3 | #277, #278 | `r6-airfield-layer` | C-2 (done), R-5 |
| **Total** | **51** | **21 tasks** | | |

**Slack, not committed (8):** G-5 model card (#56, 5) and G-6 NIST / DoD mapping (#57, 3). G-5 must land before any FR-2.1 model is built.

### Capacity

| | Points |
|---|---|
| Committed | 51 |
| Completed in past sprints (Dev + Test basis) | 36 · 31 · 31 · 55 · 46 · 49 |
| Average of all six | 41.3 |
| Range set by the Product Owner for Sprints 5 and 6 | about 50 each |

> **Points basis.** Every estimate is Dev + Test, and velocity counts the full figure. Estimates were proposed by Claude and approved by the Product Owner at refinement (#198). R-4, R-5 and R-6 splits approved and recorded at this planning (Sprint 4 action 3); totals unchanged.

### Build order

```text
 week 1:  N-3 (spoofed data)            N-5 (ring buffer) ──► N-6 (replay on rejoin)
          N-7 (standby takeover) ──► N-8 (fencing and controlled return)
          C-3 (tiered alerts)           R-5 (IATA labels) ──► R-6 (airfield layer)
          R-4 (airspace; needs the NASR class airspace file from the Product Owner)
 week 2:  N-9 (5,000-track baseline, run on the finished edge) ──► Sprint Review demo
```

Merge order when PRs overlap: N-5 before N-6 (buffer format), N-7 before N-8 (takeover path), R-5 before R-6 (labels). Everything else can merge in any order. Keep stacks short.

### Definition of Ready

All ten stories have acceptance criteria with failure cases, Dev + Test estimates, an AI governance line, and no open questions. Notes:
- **Test IDs.** N-3, N-5 to N-9 and C-3 cite test-plan IDs (TC-4.1, TC-G, TC-S). R-4 to R-6 name their tests in the PR, as R-1 to R-3 did: the test-plan catalog covers failover and resilience only.
- **Data (Product Owner, 2026-11-27):** openly published datasets (FAA NASR, OurAirports) count as public material under the AI data boundary; live or operational feeds stay forbidden. Policy updated in this planning PR.
- **Data access:** OurAirports is reachable from the build workspace (GitHub). The FAA site is not, so the Product Owner attaches the NASR class airspace file for R-4, as for R-1.
- **No real sensor data** anywhere: every sensor feed comes from the simulator's seeded scenarios (G-2 R-3).
- **Correction noted on R-6:** its criteria name `telemetry.track.v1`; the message is `telemetry.track.v2` since N-2. Recorded on the issue, rule unchanged.
- **Failover hardware is simulated:** the virtual IP, heartbeats, power loss and BMC/IPMI fencing (N-7, N-8) run in the harness, not on real hosts.

## Carried from the Sprint 5 retrospective

1. Test every story against the real thing it depends on.
2. Tests that start a server use `nexus-test-net`, wait for the subscription, and are run 20 times before the PR opens.
3. Rebuild the services before every local harness run.
4. Every ask to the Product Owner gives the place, the exact text, and a before and after.
5. Planted bugs run in a throwaway copy; every loop has a limit.
6. Sprint totals come from this file.
7. Still open from Sprint 1: decide on automating parent status on the board.

## Review: what was delivered

*Drafted from the sprint record on Nov 28 for the Product Owner to review; the sprint closes when this is merged.*

**Sprint goal: met.** The edge rides out a long cut and a failed host:
- **Spoofed or faulty sensor data** is flagged without moving a track.
- **While the edge is cut off,** tracks are kept encrypted and replayed in order on rejoin.
- **When the primary fails,** a standby takes over within 150 ms, and the failed host is fenced until a person returns it.
- **5,000 tracks** are proven at the edge.
- **Operators get tiered alerts,** and controlled airspace and airfields are in the data and on the console.

| Story | What it delivered | Points | PR |
|---|---|---|---|
| N-3 (#205) | Spoofed or faulty radar and ADS-B flagged, logged, one Caution per track per 30 s, no automatic action; ADS-B that radar contradicts is held back, never used | 5 | #280 |
| N-5 (#207) | Encrypted 72-hour ring buffer while isolated: nothing readable on disk, the oldest dropped when full with a Warning; the key store now refuses two keys with one label | 8 | #282 |
| N-6 (#208) | Chronological replay on rejoin, only after the revocation list is applied; no duplicates or gaps; a flapping link loses nothing | 5 | #284 |
| N-7 (#209) | N+1 standby takes over within 150 ms (3 missed heartbeats or a failed attestation), same track IDs; ADR-010 | 8 | #285 |
| N-8 (#210) | The failed host is fenced through its (simulated) BMC before takeover; no fence, no takeover; return is a person's step, audited | 5 | #287 |
| N-9 (#211) | 5,000 tracks at 10 Hz on the real edge, islanded capacity recorded, the overload rule; two slowdowns found and fixed; ADR-011 | 5 | #291 |
| C-3 (#215) | Tiered alerts (look and sound), storms grouped and counted, one-click acknowledgment audited with the card's name (option A), alerting failure shown on a separate path; ADR-012 | 5 | #292 |
| R-4 (#131) | Class B, C and D airspace from the FAA shapefile into the signed aerodrome bundle; bad records named, never dropped | 5 | #289 |
| R-5 (#132) | IATA display labels from OurAirports, display only, never a key | 2 | #286 |
| R-6 (#133) | Airfield layer on the console and "near KDFW" on track labels | 3 | #288 |

Outside the 51: Sprint 7 refinement (#281, 48 points proposed), the blueprint mirror for Operating Modes and the 5,500 / 7,500 / 750 scale (#283), and the nightly audit's alert #290 (below). G-5 and G-6 (slack) were not started.

### Demo for the Sprint Review

```text
 1. Edge (harness build), seeded scenario; open the console with a test operator card
 2. Spoof one aircraft's ADS-B by 3 NM ─► flagged, "not used", a Caution; the track does not move
 3. Cut the backhaul ─► ISOLATED · VIEW ONLY; the encrypted buffer fills; files hold nothing readable
 4. Restore ─► revocation list first, then the buffer replays in order; core counts match, no duplicates
 5. Silence the primary's heartbeats ─► BMC powers it off, standby takes over (≤ 150 ms), same track IDs
 6. Restart the fenced host ─► it stays out; a person re-admits it ─► back as standby, audited with the name
 7. 5,000 tracks at 10 Hz (release build) ─► slowest block about 20 ms; ramp to 6,000 ─► one overload Warning
 8. Fire an alert storm ─► P1 on top, 600 alike as one line; click once ─► "seen by Test Operator 01", audited
 9. Stop the alert service ─► "ALERTING FAILED" in the header; restart ─► the P1 raised meanwhile is on top
10. Console map: airfields, "near KDFW" labels; the aerodrome bundle now carries Class B/C/D airspace
```

### Defects the tests found in real conditions

| Found in | Defect | How it was found | Fixed in |
|---|---|---|---|
| N-3 | "Flag over 0.5 NM, otherwise use" let a slow spoofer drag a track off radar a little at a time | A drift test (0.08 NM a second) | #280: ADS-B that radar contradicts is held back |
| N-5 | The key store silently used the first of two keys sharing a label; a restart could pick a different buffer key and leave the buffer unreadable | A planted bug left duplicate keys on the test token | #282: refused (fail closed). The same lookup in `signing_key` is carried |
| N-9 | Finding a report's track scanned every track: one 10 Hz cycle at 5,000 tracks took 52 ms (release), 2.5 s (debug) | The 5,000-track test on the real edge | #291: an address index (10.5 ms) |
| N-9 | While islanded, the buffer built 5,000 messages holding the edge's lock: sensor input stalled 63–67 ms | The islanded capacity test | #291: copy under the lock, build outside (about 17 ms) |

```text
 unit tests  ──►  passed
 5,000 tracks on the real edge · real SoftHSM · the real FAA shapefile  ──►  4 defects, all fixed before close
```

**Intermittent test failures:** two, both in the tests, not the product:
- **N-7's heartbeat grace test** failed about 5 times in 80 runs on a loaded machine, from scheduling jitter. Fixed in #287, then 80 of 80.
- **A C-3 console test** read a display frame inside the same 50 ms frame period. It now waits up to 200 ms. Fixed in #292, then 20 of 20.

### Output growth

| Sprint | Points (Dev + Test) | Say/Do |
|---|---|---|
| 0 | 36 | 100% |
| 1 | 31 | 100% |
| 2 | 31 | 94% |
| 3 | 55 | 100% |
| 4 | 46 | 100% |
| 5 | 49 | 100% |
| **6** | **51** | **100% (51 of 51)** |

```mermaid
xychart-beta
    title "Points completed per sprint (Dev + Test basis)"
    x-axis ["Sprint 0", "Sprint 1", "Sprint 2", "Sprint 3", "Sprint 4", "Sprint 5", "Sprint 6"]
    y-axis "Points" 0 --> 60
    bar [36, 31, 31, 55, 46, 49, 51]
```

Average of all seven: **42.7**. Every Sprint 6 story merged by Nov 28, day 1 of a 14-day sprint (N-3 and N-5 on Nov 27, the planning day).

### Measures

| Measure | Value |
|---|---|
| Points committed / completed | 51 / 51 |
| Stories completed | 10 of 10 |
| Task sub-issues closed | 21 (#258–#278) |
| Pull requests merged for sprint stories | 10 (#280, #282, #284–#289, #291, #292) |
| Rust tests at close | 415 (Sprint 5: 342) |
| Harness against the real services | 207 pass (Sprint 5: 132); the rest skip with a named reason |
| Harness against the simulator | 233 pass (Sprint 5: 163) |
| Planted bugs (tests of the tests) | 122 planted in the 10 story PRs, 121 caught. The one survivor, in N-7, can't be reached by a black-box test and is reviewed in code (#285). First-pass survivors in N-7, N-9 and C-3 led to new tests |
| Real defects found by tests | 4 (table above), all fixed before close |
| Records corrected in the open | #288 merged without the `approved` label. The nightly audit opened #290; the Product Owner labelled #288 and closed #290. R-4 merged with outlines simplified to within 1 m, though the Product Owner later asked to keep every point (carried below) |
| Direct commits to `main` | 0 |
| Merges without the `approved` label | 1 (#288), found by the audit and labelled afterwards |
| Money spent | $0 (N-9 adds one release build to CI, inside the free minutes) |
| Access rules loosened | 1, approved: C-3's acknowledgment request (Product Owner, option A; ADR-012) |

### Open items carried

| Item | Owner |
|---|---|
| R-4 keeps outlines within 1 m (`SIMPLIFY_TOLERANCE_M`); the Product Owner said keep every point. Setting it to 0 makes the bundle over 100 MB | Product Owner decides; then a small PR |
| The key store's `signing_key` has the same "first key found" lookup that N-5 fixed for `secret_key` | Refinement (small story) |
| CI key-store PIN for the harness step: key-store tests (N-4, N-5, N-7, N-8, TC-S-04) skip in CI and run locally | Product Owner |
| One edge carrying 5,000 tracks fills the islanding buffer (sized for 750 per edge) in about 11 hours, not 72 | Sprint 7 SC-1 (750 per edge) |
| Review boxes: ADR-010 (third key label at the ceremony), ADR-011 (rated capacity, overload rule), ADR-012 | Product Owner |
| The production edge and core are still not wired to the bus (carried from Sprint 5) | Sprint 7 or later |
| Board snapshots for the ABK hero cards (window too narrow in this session) | Product Owner widens the window, or counts only |
| Stray branch `n9-5000-tracks` (superseded by #291) can be deleted | Product Owner |

### Backlog status after Sprint 6

| Item | Status |
|---|---|
| Feature 2 — Edge Sensing & Islanding (#13) | All Sprint 5–6 stories done (SP-2, N-1 to N-10) |
| Feature 4 — Console (first slice, #201) | C-1 to C-3 done |
| Aerodrome data | R-1 to R-6 done |
| Feature 5 — AI Governance (#51) | 4 of 6 done; G-5 and G-6 not started (slack) |
| Sprint 7 | Refined in #281 (48 points proposed): from tested system to live operation |

## Retrospective

*Drafted from the sprint record for the Product Owner to review.*

### What went well

- All ten stories done, Say/Do 100%, every story merged by day 1. The sprint goal was met in tests against the real edge, not only the simulator.
- Testing against the real thing found real defects again. Two of them are performance problems that only show at 5,000 tracks on an optimized build.
- Planted bugs kept the tests honest: 121 of 122 caught. Every first-pass survivor became a new test, or was explained.
- Governance worked as designed. The nightly audit caught the one merge without a label (#288). The one access rule loosened (C-3) was asked first, with a before and after, and recorded in ADR-012.
- Sprint 5's actions held: each PR names its 20-run result, planted bugs ran in throwaway copies, and asks gave the exact place and text.

### What to improve

| Observation | Effect | Action |
|---|---|---|
| Work in progress lived only on one workspace, which was lost | The C-3 draft had to be rebuilt | Push work in progress to its branch after every working step (in place since Nov 28) |
| Two Claude sessions worked Sprint 6 at once, each with a merge listener | N-9 was built twice; R-4 was built in one session while the Product Owner answered its questions in the other | One session owns the sprint. Before starting, check GitHub for open branches and PRs and ask which session leads |
| Product Owner answers went to one session only | R-4 merged with 1 m simplification after the Product Owner said keep every point | Record each Product Owner decision as a comment on its issue, where any session sees it before building |
| A PR merged without the `approved` label | The nightly audit opened #290 | Add `approved` before merging; the nightly audit stays the backstop |
| A debug build said nothing about capacity: 2.5 s against 52 ms per cycle | Timing checks were meaningless in CI | Capacity and timing tests run on a release build (in place since #291) |

### Actions for Sprint 7

1. Test every story against the real thing it depends on (kept).
2. Tests that start a server use `nexus-test-net`, wait for the subscription, and are run 20 times before the PR opens (kept).
3. Push work in progress to its branch after every step; nothing lives only on one machine.
4. One session owns the sprint; check open branches and PRs before starting work.
5. Record each Product Owner decision on its issue.
6. Timing and capacity tests run on a release build.
7. Planted bugs run in a throwaway copy with its own build folder (kept).
8. Still open from Sprint 1: decide on automating parent status on the board.
