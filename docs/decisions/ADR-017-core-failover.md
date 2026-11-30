# ADR-017 — Core failover with no outage at the operator's screen

**Story:** CORE-3 · **Status:** Proposed · **Date:** 2026-11-30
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
   - **The claim is a compare-and-set from the revision the standby last saw** while the old holder was alive (`Lease::claim(me, seen_revision)`). If the lease has changed since, the claim fails and names the holder. A core therefore never takes the lease from a holder it has not seen fail, and two cores claiming from the same revision cannot both win. (A first version re-read the revision at claim time; the race test caught both cores being told "confirmed".)
3. **A serving-but-not-yet-active core is honest.** Consoles show "Failover in progress — writes paused" (Caution) until the lease is confirmed. Acknowledgements arrive only after commit, so nothing is ever shown as written that is not.
4. **Sessions survive.** Operator sessions are state-store records (written once at sign-in). The secondary validates a presented session against its copy, so no re-login. Edge tunnels reconnect to the secondary with their existing certificates (`connect_cluster` lists both cores).
5. **Triggers.** A full outage (no heartbeat), or the primary's own degraded rule (CORE-2: node lost > 5 s, or commits > 50 ms for 10 s), checked **every 50 ms**, so failover starts within 100 ms of the boundary (TC-4.3-05). A degraded primary hands over in an orderly way: it steps the store's leadership away if it holds it (ADR-016: ~53 ms) and releases the lease.
6. **RTO as measured.** TC-4.3-01's `core_failover_complete` is logged when the secondary is serving consoles with sessions intact. The lease confirmation time is logged separately (`core_writes_resumed`) and must come before any write is acknowledged.

## Measured (local three-server store, `crates/core-state/tests/cluster.rs`)

- Two cores racing for the lease from the same revision, 20 rounds: exactly one confirmed each round; the other told who holds it.
- The server leading the lease's stream lost: a claim stays unresolved (never falsely confirmed) and is confirmed **4.5–7.9 s** later (5 runs), the NATS election of ADR-016. This is why serving starts at 500 ms of silence and does not wait for the lease.

## Consequences

- Edges and consoles must know both cores' addresses (already true for edges via `connect_cluster`).
- Buffered writes are bounded in memory (proposed: 10,000 or 30 s, whichever first); past that the core refuses new writes with a P1 rather than drop any.
- The predictive trigger (CORE-4) and controlled failback (CORE-5) use the same lease.

## Product Owner review

- [ ] Serve on 500 ms heartbeat silence; write only on the confirmed lease
- [ ] "Failover in progress — writes paused" Caution while the lease is pending
- [ ] Write buffer limit: 10,000 writes or 30 s, then refuse with a P1
