# ADR-017 — Core failover with no outage at the operator's screen

**Story:** CORE-3 · **Status:** Proposed (built; for Product Owner review) · **Date:** 2026-11-30
**Blueprint:** 4.3 (RTO ≤ 5 s, RPO 0) · **Builds on:** ADR-016 (state store; Product Owner decision 2026-11-30: option 2, "No outages is always the way to proceed") · **Tests:** `test-harness/tests/test_4_3_core_failover.py` (TC-4.3-01, -02, -05, -06)

## Context

Two regional cores (primary and secondary) share the state store of ADR-016: one JetStream stream over three sites. Losing the store's Raft leader without warning pauses state writes for 4–9 s (measured 4.0–8.1 s), longer than the 5 s RTO. The Product Owner chose option 2: RTO is measured at the operator's screen, so the picture must stay live during that pause, and no acknowledged write may be lost.

## Decision

```text
   edges ── tracks ──► both cores (hot standby: the secondary builds the same picture)
                          │
   primary core ── heartbeat every 100 ms on core NATS (not JetStream) ──► secondary core
                          │
   primary lost ─► no heartbeat for 500 ms ─► secondary SERVES the picture to consoles
                                              at once (read side: no outage)
                                            ─► and claims the ACTIVE lease in the store
                                               (compare-and-set on the last revision)
                                            ─► only once the lease is confirmed does it
                                               ACCEPT writes; until then writes are
                                               buffered and retried with the same ids
```

1. **Hot standby.** Edges send tracks to both cores; both run intake and the system picture (CORR-1). The secondary's picture is current when it takes over, so serving it needs no state from the store.
2. **Two speeds of failover.**
   - **Serving (read side):** the secondary serves consoles as soon as it has heard no heartbeat from the primary for **500 ms**. Heartbeats go over plain core NATS, which keeps working during a JetStream election. Operators' consoles reconnect to it with their existing session (see 4), so the screen never goes blank.
   - **Writing (write side):** only the holder of the **ACTIVE lease** writes state. The lease is a record in the state store taken by compare-and-set on its last revision, so two cores can never both hold it (no split brain for writes). During a JetStream election the claim waits; writes meanwhile are buffered, then confirmed with their original ids (RPO 0, ADR-016).
   - **The claim is a compare-and-set** on a revision (`Lease::claim(me, revision)`): if the lease changed since that revision, the claim fails and names the holder, so two cores claiming from the same revision cannot both win. (A first version re-read the revision inside the claim; the race test caught both cores being told "confirmed".)
   - **A held lease is claimed only once it is abandoned:** the standby watches its revision and claims only if it stays unchanged for 300 ms (nobody renews it), and stands down if it keeps advancing for 1 s (the holder is alive). A free lease is claimed at once. (An earlier version claimed from the last revision it had read; a test with a holder that renewed but sent no heartbeats caught the standby taking a lease still in use.)
3. **A serving-but-not-yet-active core is honest.** Consoles show "Failover in progress — writes paused" (Caution) until the lease is confirmed. Acknowledgements arrive only after commit, so nothing is ever shown as written that is not.
4. **Sessions survive.** Operator sessions are state-store records (written once at sign-in). The secondary validates a presented session against its copy, so no re-login. Edge tunnels reconnect to the secondary with their existing certificates (`connect_cluster` lists both cores).
5. **Renewal and fencing.** The active core renews the lease every 100 ms by compare-and-set on its own revision. A failed renewal means the lease was taken: it stops writing and serving at once. Renewals also keep the lease's stream busy, so a lost store server is seen immediately (an idle stream noticed one only after about 10 s).
   - **Lease reads go through the stream's leader**, never a follower that may lag. After a refused claim, the claimant re-reads for up to 500 ms until the write that beat it appears (the leader checks against writes it has accepted before they are visible to reads; seen once in 20 runs of the race test).
6. **Start-up grace.** A standby that has just started does not claim a free lease for up to 10 s, so it does not race a primary that is still starting. The grace ends the moment it sees the other core holding the lease, or hears it serving; from then on silence means loss after 500 ms. (A first version ended the grace only on a heartbeat: the harness cut the primary's site before the standby had heard one, and failover took 10 s.) If no core ever serves, the standby takes over after 10 s. A core reports **ready** once its grace is over. Residual window: if the active core's site is lost before a just-started standby has read the lease once (about the first 0.1 s), the standby can only find out after the store's election, so that failover takes up to the election time (seen once in 20 runs: 6.1 s).
7. **Silence counts only from a serving peer.** A heartbeat from a core that is itself standing by does not reset the 500 ms timer, so two standing-by cores never wait on each other. A core handing over keeps serving until it sees the other core serving (or 1 s), then releases the lease.
8. **Triggers.** A full outage (no heartbeat), or the primary's own degraded rule (CORE-2: node lost > 5 s, or commits > 50 ms for 10 s), checked **every 50 ms**. Measured: failover starts 50–360 ms after the 5 s boundary, never before it (the harness simulator allows 100 ms; the real store adds the 100 ms renewal and the check). A degraded primary hands over in an orderly way: it steps the store's leadership away if it holds it (ADR-016: ~53 ms) and releases the lease.
9. **RTO as measured.** TC-4.3-01's `core_failover_complete` is logged when the secondary is serving consoles with sessions intact. The lease confirmation time is logged separately (`core_writes_resumed`) and must come before any write is acknowledged.

## Measured

Local three-server store, `crates/core-state/tests/cluster.rs`, two real core nodes:

- **Full site outage** (core A and its store server lost together): core B serving consoles **501–562 ms** later, with the operator's session valid (no re-login); writes resumed when the lease confirmed, 0.5–6.6 s; no acknowledged write lost or stored twice.
- **Degraded active core** (a store server lost for good, core A up): failover started **5.05–5.35 s** after the loss, cause `CORE_DEGRADED NODE_LOST`; orderly handover, core B active and writing. Never before 5 s; up to ~350 ms after it, from the 100 ms renewal plus the check.
- **Quorum loss through the core**: nothing acknowledged, every attempt `write_rejected NO_QUORUM`, one P1, writes kept for retry.
- **Fencing**: the lease taken from the active core by force: it stopped writing **38–45 ms** later, and acknowledged nothing after.
- **Abandoned lease**: a holder that renews but sends no heartbeats keeps the lease for as long as it renews (4 s in the test); once renewals stop, the standby takes it **0.2–0.7 s** later.

Services harness (`test-harness`, real `nexus-core` processes, `--target=services`): TC-4.3-01, TC-4.3-02 and TC-4.3-07 pass unchanged. TC-4.3-03/04 (predictive, CORE-4), TC-4.3-05 (needs commit-latency injection) and TC-4.3-08 (failback, CORE-5) are named skips.

Lease (same file):

- Two cores racing for the lease from the same revision, 20 rounds: exactly one confirmed each round; the other told who holds it.
- The server leading the lease's stream lost: a claim stays unresolved (never falsely confirmed) and is confirmed **4.5–7.9 s** later (5 runs), the NATS election of ADR-016. This is why serving starts at 500 ms of silence and does not wait for the lease.

## Predictive failover (CORE-4, TC-4.3-03/04, TC-G-07)

The active core feeds its own predicted failure score (FR-2.2, PM-6) through PM-6's 4.3 gate every 10 s:

| Score and signals | Decision (audited as `CORE_FAILOVER_DECISION`) | Effect |
|---|---|---|
| ≤ 0.85 | none | the run of high scores restarts |
| > 0.85, not yet 3 evaluations over ≥ 30 s | DENY `AWAITING_SUSTAINED_SCORE` | none |
| > 0.85 sustained, corroborated by DEGRADED or a metric past its alarm (CPU or memory ≥ 90%) | ALLOW `CORE_FAILOVER score=… corroborated_by=…` | `core_failover_started`, then the orderly handover above |
| > 0.85 sustained, not corroborated | DENY `HELD_FOR_OPERATOR` | one Caution alert with the "Fail over now" action |
| An operator presses "Fail over now" | ALLOW `OPERATOR_FAIL_OVER_NOW`, with the supervisor's name | the orderly handover |

Measured on real cores: failover started 30.06 s after the first evaluation above 0.85 (4 evaluations); the other core was serving 131 ms later. An uncorroborated 0.9 for 45 s never failed over and raised exactly one Caution. The harness's TC-4.3-03, TC-4.3-04, TC-G-07 and TC-G-08 pass against real services.

## Consequences

- Edges and consoles must know both cores' addresses (already true for edges via `connect_cluster`).
- Buffered writes are bounded in memory (proposed: 10,000 or 30 s, whichever first); past that the core refuses new writes with a P1 rather than drop any.
- The predictive trigger (CORE-4) and controlled failback (CORE-5) use the same lease.

## Product Owner review

- [ ] Serve on 500 ms heartbeat silence; write only on the confirmed lease
- [ ] "Failover in progress — writes paused" Caution while the lease is pending
- [ ] Write buffer limit: 10,000 writes or 30 s, then refuse with a P1
