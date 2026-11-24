# Sprint 2 — Planning, Review and Retrospective

**Sprint:** 2 (Secure Operator Access: the edge side) · **Dates:** Nov 23 – Dec 6, 2026 (started early; Sprint 1 closed Nov 22. **Closed early, Nov 24**: all work Done except SP-1's last task, carried to Sprint 3) · **Status:** CLOSED
**Product Owner / Scrum Master:** Wendell Killette · **Board:** Nexus Air Defense — Delivery · **Planned:** Nov 23, 2026

> **Closed early (Product Owner, Nov 24).** Sprint 2 closes Nov 24 instead of Dec 6. Sprint 3 runs **Nov 24 – Dec 7, 2026**. SP-1 (#93) and its open task #117 carry into Sprint 3. The planning sections below are kept as written on Nov 23; the review and retrospective follow them.

## Sprint goal

**The edge honours core sign-in.** Core tokens are checked at the edge over an mTLS message bus, and revocations reach a connected edge ahead of telemetry.

**MVP increment:** Sprint 1 made sign-in work at the command core. Sprint 2 carries it to the edge: a secure bus between core and edge, revocations that reach a connected edge within 1 second, and an edge that knows when it is cut off.

## Scope (Product Owner decision: all six candidates)

| Story | Points | Tasks | Branch | Depends on |
|---|---|---|---|---|
| E-3 NATS + JetStream dev setup with mTLS (spike) (#62) | 5 | #97, #98, #99, #100 | `e3-nats-mtls-spike` | — |
| A-6 Revocation push ahead of telemetry; rejected within 1 s (#28) | 8 | #101, #102, #103, #104 | `a6-revocation-push` | E-3 |
| E-4 Edge reports ISOLATED within 100 ms of losing the core (#61) | 8 | #105, #106, #107, #108 | `e4-edge-isolated` | — (two failure cases await Product Owner confirmation) |
| E-5 ADR-004: where the WORM security log is stored (#63) | 2 | #109, #110, #111 | `e5-adr-004-worm-log` | — |
| A-1b Card sign-in through Keycloak + FreeIPA (#48) | 8 | #112, #113, #114, #115 | `a1b-keycloak-freeipa` | — (spike first, #112) |
| SP-1 Spike: US aerodrome reference data (#93) | 2 | #116, #117 | `sp1-aerodrome-data` | — |
| **Total** | **33** | **21 tasks** | | |

### Capacity

| | Points |
|---|---|
| Committed | 33 |
| of which confirmed estimates before planning | 23 (E-3, A-6, E-5, A-1b) |
| set at planning | 10 (E-4: 8, was "TBD, likely 8"; SP-1: 2-point timebox) |
| Velocity: Sprint 0 / Sprint 1 / average | 36 / 26 / 31 |

The commitment is **2 points over the average**. If the sprint runs short, the natural candidate to move to Sprint 3 is A-1b (8): it is the only story the goal does not need.

### Order of work

```
 week 1:  E-3 (bus + mTLS) ─────────────►  A-6 (revocation push, needs E-3)
          E-4 (edge isolation)              continues
          E-5 (WORM ADR)   SP-1 (aerodrome spike)   A-1b spike (#112)
 week 2:  A-6 finishes; A-1b build if the spike passes; E-4 against real services
```

### Definition of Ready

Checked on each story at planning (comment of Nov 23 on each issue). Five of six meet it in full. E-4 needs the Product Owner to confirm two proposed failure cases on #61:
1. If the link monitor itself stops reporting, the edge treats the link as lost and reports ISOLATED (fail closed).
2. If the link flaps, the edge rejoins only after 200 ms of good link, with no bouncing between states.

## Carried from the Sprint 1 retrospective

- When parallel PRs touch shared files (`Cargo.toml`, `Cargo.lock`, `rust-ci.yml`, `docs/repo-layout.md`), state the merge order up front.
- Every PR lists its task sub-issues in its "Closes" line.
- Still open: decide on automating parent status on the board.

## Correction recorded in this PR

`sprint-1.md` listed A-1b at 5 points (from the Sprint 0 plan). The issue was re-estimated to 8 on Nov 17. Corrected with a visible note.

## Review: what was delivered

**Sprint goal: met.** Core tokens are checked at the edge over an mTLS message bus, revocations reach a connected edge within 1 second and ahead of telemetry, and the edge knows when it is cut off.

> **Corrected Nov 24 (during Sprint 3, A-3):** the goal was **partly met**, not met. Nothing built in Sprint 2 checked a core sign-in token at the edge: no story covered it, and A-6's edge session table trusted its caller. The bus over mTLS, revocations within 1 s and islanding were delivered as stated. The edge token check was built in A-3 (#34, `crates/edge-access`).

| Story | What it delivered | Points | PR |
|---|---|---|---|
| E-3 (#62) | NATS + JetStream over mutual TLS, edge leaf to core hub, in CI (ADR-002 spike results) | 5 | #119 |
| A-6 (#28) | Revocation lists signed in the key store, pushed on their own security link ahead of telemetry, applied at the edge within 1 s; unsigned, altered, older or expired lists refused; a P1 alert for every list an edge fails to acknowledge | 8 | #120 |
| E-5 (#63) | ADR-004: the WORM security log lives in JetStream with delete and purge denied, a hash chain and signed checkpoints, mirrored to the core, kept 3 years | 2 | #121 (decision recorded in #134) |
| A-1b (#48) | Card sign-in through FreeIPA and Keycloak, tested end to end in CI. The spike found that Keycloak does not log every refused sign-in, so a NAD sign-in gateway now sits in front of Keycloak and writes a `security.audit.v1` record for every attempt. Keycloak trusts only the FreeIPA card issuer | 8 | #123, #124, #125, #126 |
| E-4 (#61) | The edge watches its own link: cut, loss, latency and a silent link check each isolate it within 100 ms of the rule's window; 100–250 ms latency degrades it with a Caution; it rejoins only after unbroken good link, so a flapping link does not bounce it | 8 | #135 |
| SP-1 (#93) | ADR-005: aerodrome reference data keyed by FAA location identifier, loaded from FAA NASR through a signed two-person import; follow-on stories R-1 … R-6 (#128–#133) created. **Not done:** task #117, FR-1.4 into the blueprint (waits on the Google Doc master) | 2 (carried) | #122 (decision recorded in #134) |

### How it fits together

```
 core ── NATS leaf over mTLS (E-3) ──► edge
   │      ├─ security link: signed revocation lists, first (A-6) ──► refused ≤ 1 s, acknowledged
   │      └─ telemetry link
   │
   card ──► NAD sign-in gateway (audits every attempt) ──► Keycloak ──► FreeIPA   (A-1b)
                                                                       
 edge link monitor (E-4): HEALTHY ⇄ DEGRADED ⇄ ISOLATED, system.health.v1 on every change
 WORM security log (E-5 / ADR-004): decided, built in A-9
```

### Measures

| Measure | Value |
|---|---|
| Points committed | 33 |
| **Points completed (velocity)** | **31** (Sprint 1: 26, Sprint 0: 36). SP-1's 2 points carry to Sprint 3 |
| Stories completed | 5 of 6 |
| Task sub-issues closed | 20 of 21 (#97–#116); #117 carried |
| Pull requests merged for sprint stories | 9 (#119–#126, #135), each with every CI check green at merge |
| Rust tests in the workspace at close | 142 (Sprint 1: 85) |
| Harness tests now running against the real services | TC-4.1-01, -02, -03 (islanding), plus the sign-in end-to-end workflow |
| Bugs caught by tests before merge | 2: revocation-key parsing misread about 1 key in 256 (found by CI, fixed with a regression test); a second missed revocation list raised no alert |
| Planted bugs caught (tests of the tests) | sign-in gateway checks and 4 of 4 in the link monitor |
| Direct commits to `main` | 0 |
| Money spent | $0 |
| Access rules loosened | 0 |

## Retrospective

*Draft observations from the sprint record — Product Owner to edit or add.*

### What went well

- The sprint goal was met in two days, one story per PR, each with green CI and an AI use section.
- The A-1b spike paid off: it found that Keycloak cannot audit every refused sign-in (a certificate from another CA leaves no trace at all). That became a decision (the NAD sign-in gateway) before any production design was built on Keycloak alone.
- CI found a real, rare bug: about 1 revocation key in 256 was parsed wrongly. It was fixed and pinned with a test that searches for such keys.
- Fail closed held everywhere: a silent link check isolates the edge; an unsigned, older or expired revocation list is refused; an unknown card is refused and audited.
- The Product Owner's failure cases for E-4 went straight into tests and into the code, with no rework.

### What to improve

| Observation | Effect | Fixed / action |
|---|---|---|
| Two decision PRs (#121 ADR-004, #122 ADR-005) merged while their decision boxes were still empty | The repo said "awaiting decision" after the decisions were made | Recorded afterwards with visible notes in #134. Action: a decision PR stays open until its boxes are ticked, or is merged as "proposed" with a follow-up named in the PR |
| Claude's Google connection can read the blueprint master but not edit it | #117 (FR-1.4) could not be finished; carried to Sprint 3 | Action: Product Owner pastes the changes, or gives the connected account Editor access |
| Task #108 said TC-4.1-01 … 04 pass; 04 still skips because tracking is not built yet | A closed task overstates what passed | Noted in the review. Action: write harness acceptance criteria as "pass or skip with a named reason" when they depend on later stories |
| The A-1b spike took 9 CI rounds to get FreeIPA running in a container | Slower spike | Known fixes are now in `infra/spike-a1b/run.sh`; A-1c (#127) deploys the stack from code |
| GitHub access from the AI session dropped once, and CI artifact downloads are blocked | Diagnostics had to be printed into job logs | Working as designed; keep printing diagnostics into logs |
| A merge listener ran every 15 minutes so work continued without prompting | Work moved straight on after each merge | Keep for Sprint 3 |

### Actions for Sprint 3

1. Finish #117: FR-1.4, the two E-4 clarifications in 4.1 and the 3-year retention in FR-3.3 go into the Google Doc master first, then `Architecture.MD`.
2. Decision PRs stay open until the Product Owner ticks the boxes.
3. Harness acceptance criteria say "pass, or skip with a named reason" where they depend on later stories.
4. Still open from Sprint 1: decide on automating parent status on the board.

## Sprint 3 (proposed, for Sprint Planning)

**Dates:** Nov 24 – Dec 7, 2026 · **Proposed goal (Product Owner to set):** an isolated edge is safe to operate. On islanding every session drops to read-only without slowing the track display, control comes back only through the two-person card and co-sign, and on reconnect verified revocations come first. Every access event is written to the WORM log.

| Candidate | Points | Why now |
|---|---|---|
| SP-1 Aerodrome data spike, task #117 (#93) — carried | 2 | Blueprint wording only |
| A-3 Every session drops to read-only within 100 ms of islanding (#34) | 5 | E-4 now reports ISOLATED |
| A-8 Sessions stay read-only until the operator signs in again (#35) | 2 | Follows A-3 |
| A-4 Read-only never blocks the track display (≥ 10 Hz) (#26) | 2 | Guards A-3 |
| A-5a Two-person co-sign checked by the edge key store (#27) | 8 | Only way to regain control while isolated |
| A-5b Isolated control grant: expiry, renewal and audit (#65) | 3 | Completes A-5a |
| A-7a On reconnect: verified revocations first, then replay (#29) | 5 | E-4's rejoin point is ready for it |
| A-9 Every access event written to the WORM security log (#30) | 5 | ADR-004 is accepted |
| **All of the above** | **32** | Velocity so far: 36, 26, 31 |

> **Corrected at Sprint 3 Planning (Nov 24):** the points above are the stories' Dev estimates only. Each story is estimated as Dev + Test; with the totals the same eight items are **55 points** (A-3 8, A-8 3, A-4 3, A-5a 13, A-5b 5, A-7a 13, A-9 8, SP-1 2). The Product Owner kept all eight. See `sprint-3.md`.

Also in the backlog: A-7b (#64, 3), A-10 (#31, 8), A-1c (#127, 5), R-1 … R-6 (#128–#133, 23), G-3 … G-6 (#54–#57).

Points, final scope and the goal are set by the Product Owner at Sprint Planning. Tasks (sub-issues) are created at Sprint Planning only for the stories pulled in.
