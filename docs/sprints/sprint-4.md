# Sprint 4 — Planning, Review and Retrospective

**Sprint:** 4 (Secure Operator Access: the isolated site, proven end to end) · **Dates:** Nov 24 – Dec 7, 2026 (Sprint 3 closed early, Nov 24) · **Status:** IN PROGRESS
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

*To be written at the Sprint 4 Review.*

## Retrospective

*To be written at the Sprint 4 Retrospective.*
