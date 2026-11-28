# Sprint 5 — Planning, Review and Retrospective

**Sprint:** 5 (Edge Sensing begins: live tracks on screen) · **Dates:** Nov 26 – Dec 9, 2026 (Sprint 4 closed early, Nov 25) · **Status:** CLOSED (Nov 27) · 49 of 49 · Product Owner merged the review and retrospective as written (#257)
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

*Drafted from the sprint record on Nov 27 for the Product Owner to review; the sprint closes when this is merged.*

**Sprint goal: met.** Simulated radar and ADS-B reach the edge in ASTERIX, become Kalman tracks, and draw on the operator console at 60 Hz (feed 18–19 Hz, target ≥ 10 Hz), still running in VIEW ONLY when the link is cut. Tracks reach the core signed and encrypted. FAA aerodrome data crosses the air gap only through a signed, two-person import and reaches the edges.

| Story | What it delivered | Points | PR |
|---|---|---|---|
| SP-2 (#202) | ASTERIX CAT048 (radar) and CAT021 (ADS-B) decoder and encoder, a seeded scenario generator, ADR-007 | 2 | #241 |
| N-1 (#203) | Radar and ADS-B into one measurement type at the edge; sensors that go quiet are noticed | 5 | #242 |
| N-2 (#204) | IMM Kalman tracking at the edge, `telemetry.track.v2` (Product Owner decision); tuned by measurement across 20 seeds | 8 | #243 |
| N-4 (#206) | Track messages signed (HMAC-SHA384) and encrypted (AES-256-GCM) with keys held in the key store; the core refuses tampered, replayed, foreign and out-of-date messages; ADR-008 | 5 | #245 |
| N-10 (#212) | Edge health messages in `system.health.v2` (Product Owner decision): CPU, memory, thermal, latency; kept 72 h while isolated and sent in order on rejoin; the core refuses and audits bad ones | 3 | #250 |
| C-1 (#213) | Console shell in plain TypeScript and canvas, served only over mTLS from the node, offline package mirror with an integrity check | 5 | #246 |
| C-2 (#214) | Live tracks on the console: 60 Hz redraw, VIEW ONLY banner, ISOLATED when the link is cut, stale tracks marked, never hidden | 8 | #247 |
| R-2 (#129) | Signed, two-person import of aerodrome data at the core (data officer + supervisor cards), FAA SHA-256 recorded | 5 | #248 |
| R-3 (#130) | Aerodrome data pushed to edges over the security link, kept while isolated, Caution when the cycle expires | 3 | #249 |
| G-3 (#54) | Every PR names its accountable human approver; the `governance` check and the nightly audit enforce it | 2 | #251 |
| G-4 (#55) | Written AI data boundary; the `secrets` check (gitleaks, pinned) scans every commit; no AI in the shipped system, tested | 3 | #252 |

Outside the 49: bug #216 (islanding stamped before the cut that caused it) fixed first in #240, as planned. Also merged: #244 (Rust CI on merges to main, warm cache), #253 and #256 (intermittent test failures, below), #255 (blueprint 3.2 mirrored from the Google Doc).

### Demo for the Sprint Review

```text
 1. Start the edge and core (harness build), seeded scenario, 12 tracks
 2. Open the console with a test operator card ─► tracks moving, VIEW ONLY, 60 Hz
 3. Cut the backhaul ─► banner turns ISOLATED · VIEW ONLY; tracks keep moving
 4. Silence the sensors 7 s ─► every track marked STALE, none hidden
 5. Core: track counts show good messages accepted; tampered and replayed ones refused
 6. Import a signed NASR bundle: one card refused, data officer + supervisor accepted
 7. Edge receives it; set the clock past the cycle ─► "Aeronautical data out of date" Caution
 8. Open any recent PR ─► AI use section, named approver, `governance` and `secrets` green
```

### Defects the tests found in real conditions

| Found in | Defect | How it was found | Fixed in |
|---|---|---|---|
| Bug #216 | The edge stamped its islanding event before the cut that caused it | Intermittent CI failure | #240 |
| N-4 | SoftHSM reports a bad AES-GCM tag as a general error; a tampered message would have been an error, not a refusal | Tests against the real SoftHSM | #245 |
| N-4 | The signed fields were joined without lengths, so two different messages could sign the same | Review while writing the tests | #245 |
| C-1 | `npm` does not check the integrity of a local package file; a swapped TypeScript tarball would have been used | Checking the offline mirror | #246 |
| C-1 | The warning colour failed the contrast check on the panel | Contrast test | #246 |
| C-2 | The feed ran at 9–10 Hz, under the 10 Hz target | Real Chrome against the real edge | #247 |
| R-2/R-3 | The import-key reader misread about 1 key in 256 and refused it | A test that failed once in local CI | #250 |

```text
 unit tests (written by the same hand as the code)   ──►  passed
 real SoftHSM · real nats-server · real Chrome · real FAA file  ──►  7 defects, all fixed before close
```

**Intermittent test failures:** three tests failed now and then for reasons in the tests, not the product: an A-10 event filter that counted a step from the same millisecond (#250), a subscription that reached the bus after the messages (#253), and two tests handed the same port (#256). Each was reproduced, fixed, and stress-run (0 failures in 100 and in 110 runs).

### Output growth

| Sprint | Points (Dev + Test) | Say/Do |
|---|---|---|
| 0 | 36 | 100% |
| 1 | 31 | 100% |
| 2 | 31 | 94% |
| 3 | 55 | 100% |
| 4 | 46 | 100% |
| **5** | **49** | **100% (49 of 49)** |

```mermaid
xychart-beta
    title "Points completed per sprint (Dev + Test basis)"
    x-axis ["Sprint 0", "Sprint 1", "Sprint 2", "Sprint 3", "Sprint 4", "Sprint 5"]
    y-axis "Points" 0 --> 60
    bar [36, 31, 31, 55, 46, 49]
```

Average of all six: **41.3**. Every Sprint 5 story merged by Nov 26, day 1 of a 14-day sprint (planned Nov 25).

### Measures

| Measure | Value |
|---|---|
| Points committed / completed | 49 / 49 |
| Stories completed | 11 of 11 |
| Task sub-issues closed | 22 (#217–#238) |
| Pull requests merged for sprint stories | 11 (#241–#243, #245–#252), every check green at merge |
| Rust tests at close | 342 (Sprint 4: 232) |
| Harness against the real services | 132 pass (Sprint 4: 67); the rest skip with a named reason |
| Harness against the simulator | 163 pass |
| Planted bugs (tests of the tests) | 112 planted in the 11 story PRs, 110 caught; the 2 C-1 survivors are explained in #246. First-pass survivors in N-1, N-2 and N-10 led to new tests |
| Real defects found by tests | 7 (table above), all fixed before close |
| Records corrected in the open | CI failed twice on a PR and was explained in it (#247 mirror script, #250 A-10 filter); a stale local build reported on #255; the N-4 and N-10 task titles name v1 and carry a correction note for v2 |
| Direct commits to `main` | 0 |
| Merges without the `approved` label | 0 |
| Secrets in history | 0 (gitleaks over the full history) |
| Money spent | $0 |
| Access rules loosened | 0 |

### Open items carried

| Item | Owner |
|---|---|
| Production edge and core are not yet wired to the bus (harness stand-ins prove the paths); when they are, the core resends aerodrome bundles until each edge confirms | Sprint 6 or later story |
| Status-change health events are still `system.health.v1` | Refinement |
| FreeIPA must issue data-officer cards for R-2 | Product Owner |
| An edge restarted with an expired aerodrome copy loads it (with the Caution) | Refinement |
| ADR-007 and ADR-008 review boxes; the ADR-008 containment question | Product Owner |
| Optional: give `SOFTHSM_USER_PIN` to the CI harness step so three Python key store tests run there | Product Owner |
| Run `main-audit` by hand once to see the new approver check pass | Product Owner |

### Backlog status after Sprint 5

| Item | Status |
|---|---|
| Feature 2 — Edge Sensing & Islanding (#13) | SP-2, N-1, N-2, N-4, N-10 done. N-3, N-5 to N-9 planned for Sprint 6 |
| Feature 4 — Console (first slice, #201) | C-1 and C-2 done; C-3 (tiered alerts) for Sprint 6 |
| Aerodrome data | R-1 to R-3 done; R-4 to R-6 for Sprint 6 |
| Feature 5 — AI Governance (#51) | 4 of 6 done (G-1 to G-4); G-5 and G-6 are Sprint 6 slack |
| Feature 3 (#12) | Not yet decomposed |

## Retrospective

*Drafted from the sprint record for the Product Owner to review.*

### What went well

- All eleven stories done, Say/Do 100%, the sprint goal shown on a real console in a real browser, not only in tests.
- Testing against the real thing paid off again: seven product defects caught before close (real SoftHSM, real nats-server, real Chrome, the real FAA file).
- Planted bugs kept the tests honest: 110 of 112 caught, and first-pass survivors in N-1, N-2 and N-10 turned into new tests.
- Governance is now automatic, not only written: every PR names its approver, every commit is scanned for secrets, and both checks ran on their own PRs.
- Product Owner decisions came fast (v2 track and health schemas, PRs in any order, fix the flaky tests now), so nothing waited on a question.

### What to improve

| Observation | Effect | Action |
|---|---|---|
| Three intermittent test failures, all in tests that start a server and talk to it | Red CI once on main and once on a PR; reruns and two fix PRs | Any test that starts a server uses `nexus-test-net` and waits for the subscription, and is run 20 times before its PR opens |
| A local harness run used program files built from another branch | A false failure, reported in #255 | Rebuild the services before every local harness run |
| An ask to the Product Owner was too short ("paste the blueprint 3.2 block into the Doc") | The Product Owner had to ask what was meant | Every ask says where, what, and gives the exact text, with a before and after |
| One planted-bug script would have reset uncommitted work, and one test hung | Caught before harm; time lost | Planted bugs always run in a throwaway copy; every wait or retry loop has a limit |
| Four PRs waited about five hours for review, then merged together | Work queued between merges | Keep PRs small and say in each which can merge in any order |

### Actions for Sprint 6

1. Test every story against the real thing it depends on (kept from Sprint 4).
2. Tests that start a server use `nexus-test-net`, wait for the subscription, and are run 20 times before the PR opens.
3. Rebuild the services before every local harness run.
4. Every ask to the Product Owner gives the place, the exact text, and a before and after.
5. Planted bugs run in a throwaway copy; every loop has a limit.
6. Sprint totals come from the sprint file (kept).
7. Still open from Sprint 1: decide on automating parent status on the board. The board could not be checked from here this sprint (it needs GitHub's GraphQL API, which this session can't use).

## Sprint 6 (proposed, for Sprint Planning)

From the refinement in `docs/refinement/sprints-5-6-backlog.md` (#198): **islanding, failover, spoofing, alerts.**

| Stories | Points |
|---|---|
| N-3 spoofed or faulty data · N-5 encrypted 72 h buffer · N-6 chronological replay | 5 + 8 + 5 |
| N-7 standby takeover · N-8 fencing and controlled return · N-9 5,000-track baseline | 8 + 5 + 5 |
| C-3 tiered alerts | 5 |
| R-4 airspace polygons · R-5 IATA labels · R-6 airfield layer on the console | 5 + 2 + 3 |
| **Total** | **51** (slack: G-5, G-6, 8 points) |

**Proposed Sprint 6 goal (Product Owner to set):** an edge that survives a long cut and hands over cleanly: spoofed data refused, 72 hours buffered and replayed in order, a standby that takes over, and alerts on the console.

Before planning: confirm Dev + Test splits, and decide the open items above that become stories.
