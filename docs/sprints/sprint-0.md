# Sprint 0 — Review and Retrospective

**Sprint:** 0 (Platform Foundations) · **Dates:** Nov 16 – Nov 17, 2026 (closed early; planned to Nov 29) · **Status:** CLOSED
**Product Owner / Scrum Master:** Wendell Killette · **Board:** Nexus Air Defense — Delivery

## Sprint goal

Stand up the platform every later feature builds on (languages, message bus, identity stack, repo layout, CI, harness connection, free-tier safeguards), with **$0** spent and no access rule loosened.

**Result: met.**

## Review: what was delivered

| Story | What it delivered | PR |
|---|---|---|
| F-1 | Languages and runtimes chosen: Rust for edge and core, TypeScript kiosk console (ADR-001) | #38 |
| F-2 | Message bus chosen: NATS + JetStream (ADR-002) | #39, #44 |
| F-3 | Identity stack chosen: FreeIPA + Keycloak, PIV cards, TPM + YubiHSM; SoftHSM2 in development (ADR-003) | #40, #44 |
| F-4 | Rust workspace, one shared copy of the 3 data schemas, console and IaC folders | #41 |
| F-6 | CI on every pull request: format, lint, build, tests, vulnerability scan (`rust`) plus the 59-case harness (`simulator`) | #42 |
| F-5 | The same harness tests run against the real Rust services (`--target=services`) | #43 |
| F-7 | Free-tier safeguards; nightly audit proven against a direct commit to `main` (#46) | #37, #47 |
| **A-2** (pulled forward) | Edge nodes can never cache a credential; every refused sign-in is logged | #45 |

### Numbers

| Measure | Value |
|---|---|
| Points committed (Feature 0) | 31 |
| Points pulled forward (A-2) | 5 |
| **Points completed (velocity)** | **36** |
| Stories completed | 8 of 8 started |
| Pull requests merged | 9 in the sprint (#38–#45, #47), plus #37 the day before |
| CI checks on every PR | 2 (`simulator`, `rust`) — all green at merge |
| Money spent | $0 |
| Access rules loosened | 0 |

### Not started (moves to Sprint 1)

| Story | Points | Why |
|---|---|---|
| A-1a Card sign-in: virtual card check + ≤ 15 min tokens | 8 | Split from A-1 on Nov 17; not started before close |

## Retrospective

*Draft observations from the sprint record — Product Owner to edit or add.*

### What went well

- All Feature 0 stories finished inside the sprint, one pull request per story, each with green CI.
- Decisions were written down before code (three ADRs), so later stories built on settled choices.
- Strict access held throughout: test-only harness channel refused in production builds; edge sign-in gate that cannot store a credential.
- Stayed on GitHub Free and free tools for everything.

### What to improve

| Observation | Effect | Fixed / action |
|---|---|---|
| The GitHub web file editor would not open from browser automation | Commits went through the upload page, one folder at a time | Workaround in place; deletes need a manual click |
| First F-5 CI run failed on an 8-hour soak test against real time | One extra commit | Fixed: long real-time waits are a named skip on services |
| ADR-002/003 merged while their decision line still said PROPOSED | Record briefly out of step with the decision | Fixed in #44; action: tick the decision box in the same PR |
| Cards needed manual moves to Review | Board could lag the work | Action: decide whether to automate "PR opened → Review" |
| Parent items (Epic, Feature 1, Sub-feature 1.2) sat in Backlog while children were Done | Hierarchy view read wrong | Fixed Nov 17: moved to In Development |

### Actions for Sprint 1

1. Tick the ADR decision box in the same PR as the decision.
2. Capture the board at every milestone (`docs/board-history/`).
3. Decide on the "PR opened → Review" automation.

## Sprint 1 (proposed, for Sprint Planning)

**Dates:** Nov 17 – Nov 30, 2026 *(corrected Nov 22 to match the board's Sprint field; first written as Nov 18 – Dec 1)* · **Proposed goal:** operators sign in with a hardware card and get tokens that last 15 minutes or less.

| Candidate | Points | Status |
|---|---|---|
| A-1a Card sign-in: virtual card check + ≤ 15 min tokens (SoftHSM2) | 8 | Ready for Development |
| A-1b Card sign-in through Keycloak + FreeIPA (spike first) | 5 | Backlog |

Final scope is set by the Product Owner at Sprint Planning.

## Board at close

See `docs/board-history/2026-11-17-sprint0-close/`.
