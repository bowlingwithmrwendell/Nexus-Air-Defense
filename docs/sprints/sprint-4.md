# Sprint 4 — Planning, Review and Retrospective

**Sprint:** 4 (Secure Operator Access: the isolated site, proven end to end) · **Dates:** Nov 24 – Dec 7, 2026 (Sprint 3 closed early, Nov 24) · **Status:** ALL WORK DONE (46 of 46, Nov 25) · review and retrospective drafted for the Product Owner to close
**Product Owner / Scrum Master:** Wendell Killette · **Board:** Nexus Air Defense — Delivery · **Planned:** Nov 24, 2026

## Sprint goal

**An isolated site is proven end to end.** The co-sign and reconnect rules are proven through the real edge service. The edge writes its security log to the append-only stream, revocation lists last through a 72-hour isolation, and a breach is contained automatically.

**MVP increment:** Sprint 3 made being cut off safe in code. Sprint 4 proves it through the running services and adds what a long or hostile isolation needs: a durable log, long-lived revocation lists, review of revoked users' actions, and breach containment. Two foundation items start alongside: the sign-in stack from code and the first aerodrome data.

## Scope (Product Owner decision: "prove the isolated site", 46 points)

| Story | Points (Dev + Test) | Tasks | Branch | Depends on |
|---|---|---|---|---|
| A-5c Co-sign and reconnect proven through the real edge service (#168) — **new** | 3 + 2 = 5 | #177, #178 | `a5c-services-tc-g-01` | A-5a, A-5b, A-7a (done) |
| A-9b Edge security log on the append-only stream (#169) — **new** | 5 + 3 = 8 | #179, #180 | `a9b-edge-log-stream` | A-9 (done), ADR-002, ADR-004 |
| A-7c Revocation lists valid through a 72 h isolation (#170) — **new** | 3 + 2 = 5 | #181, #182 | `a7c-crl-72h` | A-5a, A-7a (done) |
| A-7b Flag actions by a credential revoked while isolated; P1 (#64) | 3 + 2 = 5 | #175, #176 | `a7b-revoked-while-isolated` | A-7a, A-5b (done) |
| A-10 Breach containment: revoke, isolate, P1 (#31) | 8 + 5 = 13 | #171, #172, #173, #174 | `a10-breach-containment` | A-6, A-7a, A-9 (done); A-9b |
| A-1c Deploy the sign-in stack from code (#127) | 3 + 2 = 5 | #183, #184, #185 | `a1c-signin-from-code` | A-1b (done) |
| R-1 Aerodrome register from FAA NASR (#128) | 3 + 2 = 5 | #186, #187 | `r1-nasr-register` | SP-1 (done), ADR-005 |
| **Total** | **46** | **17 tasks** | | |

**Moved to Sprint 5:** R-2 … R-6 (#129–#133, 18 points).

### Capacity

| | Points |
|---|---|
| Committed | 46 |
| Completed in past sprints (Dev + Test basis) | Sprint 0: 36 · Sprint 1: 31 · Sprint 2: 31 · Sprint 3: 55 |
| Average of all four | 38.25 |
| Range proposed at the Sprint 3 Review | 45–55 |

> **Points basis.** Every estimate is Dev + Test, and velocity counts the full figure (Sprint 3 action 1). The new stories' estimates were proposed by Claude and approved by the Product Owner at Planning. A-1c and R-1 already had totals on the Dev + Test basis (Product Owner, Nov 24); their 3 + 2 splits were recorded on the issues at Planning.

### Build order

```
 week 1:  A-5c (services-level TC-G-01) ──► A-7c (72 h revocation lists)
          A-9b (edge log on the stream) in parallel ──► A-10 (breach containment)
          A-1c and R-1 any time: no shared code with the rest
 week 2:  A-7b (flag revoked users' actions on reconnect)
          A-10 finishes once A-9b has merged
```

Merge order when PRs overlap: A-5c before A-7c (both change the co-sign tests); A-9b before A-10 (containment writes to the stream). Keep stacks short (Sprint 3 retro).

### Definition of Ready

All seven stories have acceptance criteria, estimates on the Dev + Test basis, AI governance lines and their dependencies met or inside this sprint. Refinement asked of each: "does the path it relies on exist yet?" (Sprint 3 action 2). Notes:
- **A-5c:** test cards reach the edge only in harness builds. The CI guard that keeps the test CA out of production builds must still pass.
- **A-7c:** the edge's fail-closed check does not change. Only the lists the core issues last longer. Any change that would weaken an access rule goes to the Product Owner first.
- **A-10:** "micro-segment the host" and "memory snapshot" are built and proven against the harness, on simulated hosts. A real network enforcement point arrives with the deployment stories.
- **R-1:** the NASR cycle file comes from the FAA. If this workspace cannot download it, the Product Owner attaches the file (public domain). **Open:** R-1's parent sub-feature for FR-1.4 does not exist yet. The Product Owner decides where FR-1.4 sits in the hierarchy before R-1 starts.
  **Resolved 2026-11-25:** the Product Owner placed FR-1.4 under 2.1 Telemetry Ingestion & Edge Processing; Sub-feature 2.1 (#195) was created under Feature 2 (#13) with R-1 beneath it. The Product Owner attached the 2026-10-01 NASR subscription the same day.

## Carried from the Sprint 3 retrospective

1. Velocity and planning always use the full Dev + Test estimate (applied above).
2. Refinement asks of every story: "does the path it relies on exist yet?" (applied above).
3. Dev + Test splits confirmed for A-1c and R-1 (done at Planning). R-2 … R-6 are confirmed as Dev + Test totals; record their splits at Sprint 5 Planning.
4. Still open from Sprint 1: decide on automating parent status on the board.

## Review: what was delivered

*Drafted from the sprint record on Nov 25 for the Product Owner to review and close.*

**Sprint goal: met.** The isolated site is proven through the running edge service: co-sign and reconnect (TC-G-01), the security log on the append-only stream, revocation lists that last a 72-hour isolation, and automatic breach containment. Both foundation items landed too: the sign-in site is built from code, and the first aerodrome data is in.

| Story | What it delivered | Points | PR |
|---|---|---|---|
| A-5c (#168) | TC-G-01 runs through the real edge service: test cards reach the edge only in harness builds, and the CI guard keeps the test CA out of production builds | 5 | #189 |
| A-9b (#169) | The edge writes its security log to the append-only stream; if the stream fails, new control is refused and nothing is lost | 8 | #190 |
| A-7c (#170) | CA revocation lists valid 78 h (ADR-006), so a 72 h isolation never refuses a co-sign for lack of a list | 5 | #191 |
| A-10 (#31) | Breach containment: revoke, isolate the host, memory snapshot, P1 to Security Operations and the ATC Shift Supervisor | 13 | #192 |
| A-7b (#64) | Actions by a card revoked while isolated are flagged on reconnect, with a P1 naming the card | 5 | #193 |
| A-1c (#127) | The sign-in site (FreeIPA, Keycloak in production mode, gateway) is built from code with Ansible; a second run changes nothing | 5 | #194 |
| R-1 (#128) | The FAA aerodrome register: 19,427 US aerodromes from the 2026-10-01 NASR cycle into `aero.reference.v1`; bad rows reported by line, never dropped | 5 | #196 |

### Defects the tests found in real conditions

Four real defects were found by tests that ran against the real thing (the running service, a real database, the FAA's own file). Each was fixed in the same story.

| Found in | Defect | How it was found |
|---|---|---|
| A-10 | **The edge accepted a token issued before its holder was revoked** (up to 15 minutes): it ended existing sessions only | TC-4.4-04 against the real edge |
| A-1c | **A card holder outside `nad-operators` got a token**: on Keycloak with PostgreSQL the role check ran before the card had named the user, so it was skipped. The A-1b spike passed only because its dev database kept creation order | The card sign-in checks run against the deployed site |
| A-7c | The test CA lasted only 2 days, so any long-isolation test failed on "card expired" first | The 71 h test |
| R-1 | Reported line numbers were one short on the FAA's CRLF line endings | The real NASR file |

```text
 unit tests (written by the same hand as the code)  ──►  passed
 the real service / real database / real FAA file   ──►  4 defects, 2 of them access defects
```

### Output growth

| Sprint | Points (Dev + Test) | Say/Do |
|---|---|---|
| 0 | 36 | 100% |
| 1 | 31 | 100% |
| 2 | 31 | 94% |
| 3 | 55 | 100% |
| **4** | **46** | **100% (46 of 46)** |

```mermaid
xychart-beta
    title "Points completed per sprint (Dev + Test basis)"
    x-axis ["Sprint 0", "Sprint 1", "Sprint 2", "Sprint 3", "Sprint 4"]
    y-axis "Points" 0 --> 60
    bar [36, 31, 31, 55, 46]
```

Average of all five: **39.8**. Sprint 4 committed less than Sprint 3 on purpose (46 against 55) and finished every point, all of it merged on Nov 25, day 2 of a 14-day sprint.

### Measures

| Measure | Value |
|---|---|
| Points committed / completed | 46 / 46 |
| Stories completed | 7 of 7 |
| Task sub-issues closed | 17 (#171–#187) |
| Pull requests merged for sprint stories | 7 (#189–#194, #196), every check green at merge |
| Rust tests at close | 232 (Sprint 3: 195) |
| Harness against the real services | 67 pass (Sprint 3: 48); the rest skip with a named reason |
| Planted bugs (tests of the tests) | 34 planted, all caught; 3 survived a first pass and led to new tests (A-5c grant audit, A-9b refused action, A-10 alert recipients) |
| Real defects found by tests | 4 (table above), 2 of them access defects, all fixed before merge |
| Records corrected in the open | Status messages to the Product Owner on Nov 25 gave Sprint 4 as 39 of 46 and R-1 as 7 points; both corrected the same day (41 of 46 at that point; R-1 is 5) |
| Direct commits to `main` | 0 |
| Money spent | $0 |
| Access rules loosened | 0 (one access gap closed in A-1c) |

### Backlog status after Sprint 4

| Item | Status |
|---|---|
| **Feature 1 — Secure Operator Access (#11)** | **Every story under all four sub-features is done** (1.1: 5/5 · 1.2: 6/6 · 1.3: 5/5 · 1.4: 4/4). Product Owner to decide: close Feature 1 and its sub-features, or keep one open for the production host roles A-1c left for later |
| Feature 2 — Edge Sensing & Islanding (#13) | 2 of 3 children done; Sub-feature 2.1 (#195) holds R-1. Sensor ingestion, Kalman filtering and the encrypted backhaul (FR-1.1 to FR-1.3) have no stories yet |
| Features 3 and 4 (#12, #14) | Not yet decomposed |
| Feature 5 — AI Governance (#51) | 2 of 6 done; G-3 to G-6 sized (13 points) |
| Aerodrome data | R-2 to R-6 sized (18 points) |

## Retrospective

*Drafted from the sprint record for the Product Owner to edit and close.*

### What went well

- All seven stories done, Say/Do 100%, and the sprint goal proven through the running services, not only in code.
- Testing against the real thing paid off: four defects that unit tests passed were caught before merge, two of them in access control.
- Planted bugs again kept the tests honest: 34 planted, all caught after three first-pass survivors led to new tests.
- The Product Owner's decisions arrived quickly when asked (ADR-006 list lifetime, FR-1.4 placement, the NASR file), so nothing waited long on a question.

### What to improve

| Observation | Effect | Action |
|---|---|---|
| A-1c could only be tested on GitHub's runners (no Docker here), and `no_log` hid the first errors | 8 CI rounds of about 20 minutes each | Print secret-free diagnostics on failure from the first run (now in `signin-deploy.yml`); add them to any new deploy workflow |
| Status totals in chat were added up from memory and were wrong twice | The Product Owner saw 39 of 46 and "7 points" before the correction | Take sprint totals from this file, never from memory |
| A-1c's cards sat in Backlog while its PR was open; browser updates to the board were unreliable | The board showed 5 parent cards in In Development and none of the real work | Move a story to In Development when its branch opens, and check the board at each status update |
| Review and merge set the pace again: all 46 points merged in one day once reviews came | Work waited between merges | Keep PRs small, as this sprint did (7 PRs, one per story) |

### Actions for Sprint 5

1. Test every story against the real thing it depends on (running service, real database, real file), not only unit tests.
2. Deploy and integration workflows print secret-free diagnostics on failure from the first run.
3. Sprint totals in any status come from the sprint file.
4. A story moves to In Development when its branch opens.
5. Still open from Sprint 1: decide on automating parent status on the board.

## Sprint 5 (proposed, for Sprint Planning)

**Proposed goal (Product Owner to set):** aerodrome data reaches the isolated site safely, and the AI governance controls are in place, while Feature 2 is broken into stories for the sprints that follow.

| Candidate | Points | Why now |
|---|---|---|
| R-2 Signed two-person import at the core (#129) | 5 | R-1 makes the bundle; nothing may cross the air gap unsigned |
| R-3 Push to edges; Caution when the cycle expires (#130) | 3 | Edges must hold their own copy through a 72 h isolation |
| R-4 Class B/C/D airspace polygons (#131) | 5 | FR-2.1 needs zones to flag incursions against |
| R-5 IATA display labels (#132) | 2 | Small; display only |
| G-3 Named human approver for every AI-assisted merge (#54) | 2 | P1 |
| G-4 AI tool data boundary and secret scanning (#55) | 3 | P1 |
| G-5 Model card and lifecycle for in-product ML (#56) | 5 | P2; before FR-2.1 models exist |
| G-6 Map controls to NIST AI RMF and DoD RAI (#57) | 3 | P2 |
| **Ready total** | **28** | |
| Refinement: break Feature 2 (FR-1.1 to FR-1.3, FR-2.1) into stories | to size | The 45–55 range needs more ready work; Feature 2 is next in the blueprint |

R-6 (console airfield layer, 3 points) waits for the Feature 4 console stories.

Ready work is **28 points**, below the 45–55 range. Two ways to plan:
1. **Commit 28** and spend the rest of the time on refinement of Feature 2, adding stories once they meet the Definition of Ready.
2. **Hold a refinement session before planning**, size the first Feature 2 stories, then commit 45–55 points.
