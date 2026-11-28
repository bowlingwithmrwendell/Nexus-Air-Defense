# Sprint 6 — Planning, Review and Retrospective

**Sprint:** 6 (Edge Sensing: islanding, failover, spoofing, alerts) · **Dates:** Nov 28 – Dec 11, 2026 (Sprint 5 closed early, Nov 27) · **Status:** IN PROGRESS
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

*To be written at the Sprint 6 Review.*

## Retrospective

*To be written at the Sprint 6 Retrospective.*
