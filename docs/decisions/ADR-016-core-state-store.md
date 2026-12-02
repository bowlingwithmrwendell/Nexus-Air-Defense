# ADR-016 — The core's state store

**Story:** CORE-1 · **Status:** Accepted (Product Owner, 2026-11-29: SP-4 decisions 1–4) · **Date:** 2026-11-30
**Blueprint:** 4.3 (RTO ≤ 5 s, RPO 0 via synchronous Raft) · **Spike:** SP-4 (`docs/spikes/SP-4-core-state.md`) · **Tests:** `crates/core-state/tests/cluster.rs` (TC-4.3-02, TC-4.3-07)

## Context

Blueprint 4.3 asks for zero data loss when the active core is lost. SP-4 measured three options and showed that, across regions, only three sites give both zero loss and continued writing when one site is lost.

## Decision

1. **NATS JetStream holds the core's state:** one stream, `CORE_STATE`, subjects `core.state.<kind>.<key>`, **3 replicas**, file storage. JetStream is already the bus (ADR-002), runs air-gapped, and replicates each stream with Raft.
2. **A write counts only when a majority confirms it.** `Store::write` returns `Written` only after JetStream's acknowledgement, which comes after a majority of replicas has the write. Anything else, including no answer within **2 s**, is `NotConfirmed`: the caller must treat it as not written and retry.
3. **Retries never duplicate.** Every write carries an id (`Nats-Msg-Id`); the same id within 120 s is stored once.
4. **No majority, no writes, and a P1.** The first unconfirmed write raises one P1 (`CORE_STATE_NO_QUORUM`); the first confirmed write after it logs `CORE_STATE_QUORUM_RESTORED`. Raft refuses to commit without a majority, so replicas cannot diverge.
5. **Three sites** (SP-4 decision 2): one replica per site — two operating regions and a small third site that holds only a vote and a copy (CORE-7). **Nearest other site within about 30 ms round trip** (decision 3), so a write's majority confirmation stays well under the 50 ms degraded rule.
6. **Connections are mutual TLS** through `nexus_bus::connect`. The store takes an open client.

## Measured (local three-server cluster)

- TC-4.3-02: 300 writes, the stream's leader killed after 100: every acknowledged write present afterwards, none stored twice; all 200 writes after the loss confirmed after retries. **The longest wait for one write was 4.0–8.1 s** across 40 runs.
- Under heavy load an election can time out and repeat: once, with 15 test clusters running at once on one machine, a write waited 14.4 s. The cluster tests now run at most 4 clusters at a time. In the field, the store's servers must not be starved of CPU; CORE-3 keeps the operator's picture live either way (ADR-017).
- The same loss with the client on a server that stays up (so only the Raft election counts): **5.4–7.5 s** (5 runs: 5.9, 5.4, 7.5, 6.9, 5.5 s). The wait is the election itself: NATS sends Raft heartbeats every second and a follower starts an election only after a randomised 4–9 s timeout, which the server does not let us configure.
- Planned hand-over (`Store::step_down` before the leader's server stops): **longest wait about 53 ms** in 38 of 40 runs; twice about 2.06 s, when the stopped server was the client's own and one in-flight write waited out the 2 s timeout before its retry. Nothing lost or stored twice. CORE-3 should put a server into NATS lame-duck mode before stopping it, so clients move to another server first.
- TC-4.3-07: two of three servers down: each write `NotConfirmed` within the timeout, exactly one P1; one server back: retried writes confirmed once each, one recovery event, nothing unexpected stored.
- SP-4: commit time about 0.8 ms in one region, about 14 ms across three regions 12/35 ms apart.

## Degraded rule (CORE-2, TC-4.3-05)

`Store::check_health`, called about every second, applies blueprint 4.3's rule (`crates/core-state/src/degraded.rs`):

| Condition | Boundary as tested | Result |
|---|---|---|
| A consensus node missing (not present and current) | 5,000 ms: not yet; 5,001 ms: DEGRADED | Caution `CORE_DEGRADED`, cause `NODE_LOST` |
| Write commits above 50 ms | 50 ms is not slow; an unbroken slow run spanning 9,999 ms: not yet; 10,000 ms: DEGRADED | Caution `CORE_DEGRADED`, cause `SLOW_COMMIT` |
| Back to HEALTHY (proposed) | all three nodes present and no slow commit for 10 s unbroken | `CORE_STATUS` event, no alert |

- A write that is not confirmed counts as a commit of at least 2 s (slow). If the stream cannot answer within 200 ms (no leader; CORE-3 checks every 50 ms), no node counts as present.
- Real cluster: one follower stopped → DEGRADED 5.09 s later; it back → HEALTHY 10.9–18.1 s later (the follower must catch up before it counts as current).
- The status feeds CORE-4's corroboration (a DEGRADED core plus a sustained failure score recommends failover).

## Consequences

- The core's writers (audit log, system picture, sessions) must retry `NotConfirmed` writes with the same id. CORE-3 wires the store into the shipped core with failover.
- **Risk for CORE-3 — an unplanned loss of the leader's server pauses state writes past 5 s.** Writes are never lost (RPO 0 holds), but they pause for the 4–9 s election. **Decided (Product Owner, 2026-11-30): option 2 — "No outages is always the way to proceed."** RTO ≤ 5 s is measured at the operator's screen: the core keeps the picture live from memory and buffers state writes, retrying them with the same ids, while the election runs. CORE-3's tests measure the operator's view, plus no lost acknowledged write. The options were:
  1. Accept RTO ≤ 10 s for an unplanned loss and ≤ 5 s for a planned one (maintenance always calls `step_down` first). The core buffers writes during the pause and retries them with the same ids.
  2. Keep RTO ≤ 5 s by having the core keep showing the picture from memory during the pause, so operators see no outage; only state writes wait. RTO then measures the operator's view, not the store.
  3. Look for a store with a shorter, configurable election timeout (new spike; reopens SP-4).
- The third site is new infrastructure (CORE-7).
- Retention per kind is still to decide (the audit log keeps 3 years, FR-3.3).

## Product Owner review

- [x] JetStream R3 as the state store (SP-4, 2026-11-29)
- [x] Three sites; nearest other site within ~30 ms (SP-4, 2026-11-29)
- [ ] The 2 s write timeout and the "retry with the same id" rule for every writer
- [x] Unplanned-loss RTO: option 2, no outage at the operator's screen (2026-11-30)
- [ ] CORE-2 recovery rule: HEALTHY again after 10 s all good (the blueprint does not say)
