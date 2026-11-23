# Sprint 2 — Planning

**Sprint:** 2 (Secure Operator Access: the edge side) · **Dates:** Nov 23 – Dec 6, 2026 (started early; Sprint 1 closed Nov 22) · **Status:** IN PROGRESS
**Product Owner / Scrum Master:** Wendell Killette · **Board:** Nexus Air Defense — Delivery · **Planned:** Nov 23, 2026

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
