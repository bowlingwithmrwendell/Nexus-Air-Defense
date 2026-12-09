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

Services harness (`test-harness`, real `nexus-core` processes, `--target=services`): TC-4.3-01, TC-4.3-02 and TC-4.3-07 pass unchanged. TC-4.3-03/04 (predictive, CORE-4) and TC-4.3-08 (failback, CORE-5) now pass too; TC-4.3-05 (needs commit-latency injection) is a named skip.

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

## Controlled failback (CORE-5, TC-4.3-08)

After an outage the other core keeps the lease. Traffic returns to the primary only when an operator asks, and only once the primary is ready:

1. The primary's site comes back. Its core starts, finds the other core holding the lease, and stands by.
2. Standing by, it copies the state stream into its own picture: at most 500 records and 60 ms per 50 ms tick, so copying never holds up its loss check. The picture is checked against the store's own range (first to last sequence, from the stream's leader). A gap counts as missing.
   The range alone is not trusted: a store server that has just come back can answer from its own stale copy (seen once: "resynced" after 1 of 501 records). So the active core announces in its heartbeat the highest sequence it knows (`store_seq`: its confirmed writes, plus the range read through its own connection every second), and the copy must reach that too.
3. When nothing is missing it logs `core_resynced` (`copied_writes`, `missing_after`, `took_ms`). Session records copied this way are loaded too, so an operator who signed in while the primary was away does not sign in again after failback. It keeps copying new records while it stands by, and after a failback until it has caught up.
4. **Stable period (Product Owner decision, 2026-12-03: 60 s, the same rule as a returning edge).** The copy must stay complete for 60 s (`FAILBACK_STABLE_MS`) before the primary reports itself resynced in its heartbeat (`resynced`, `resynced_to`) and logs `core_failback_ready`. Any gap restarts the period, and a primary that was ready logs `core_failback_not_ready`. Tests and the services harness compress the period to 2 s, as ADR-011 compresses time.
5. A shift supervisor asks the active core for the failback. It is accepted only if the person holds the `ATC_SHIFT_SUPERVISOR` role, this core is active and is not the primary, and the primary said within the last 500 ms that its copy reaches what this core knew 500 ms before (so writes may keep flowing). Otherwise it is refused with a reason (`NOT_SUPERVISOR`, `PRIMARY_NOT_RESYNCED`, `ALREADY_ON_PRIMARY`, `NOT_ACTIVE`, `FAILBACK_IN_PROGRESS`).
6. Both outcomes are `security.audit.v1` records under the person's name and role (ALLOW `CONTROLLED_FAILBACK`, or DENY `FAILBACK_REFUSED <reason>`).
7. An accepted failback is the orderly handover above (`core_failback_started`, then `core_failback_complete` when the lease is released): the active core keeps serving until the primary serves, so the operator's screen never goes blank.
8. **A failback the primary does not complete aborts.** Unlike a degraded handover, the active core never releases the lease to nobody: if the primary is not serving within 1 s and has gone silent (it was lost again), or within 5 s while it is still running (`FAILBACK_WAIT_MS`; its store may be electing a leader), the active core returns to ACTIVE with the lease it still holds, logs `core_failback_aborted` and raises a P2 (`CORE_FAILBACK_ABORTED`). It never stops serving. *Amended Dec 8, 2026 (SP-7, #467): the 5 s wait for a running primary, and a heartbeat read more than 500 ms after it arrived no longer starts a takeover.*

Measured on real cores (local three-server store), 20 runs each:
- refused while the primary was down, and again when it had resynced and then gone down (its readiness went stale within 500 ms);
- 320 records copied in 149–258 ms, 0 missing;
- primary serving 77–186 ms after the failback was accepted (cluster test), with writes still flowing;
- services harness (TC-4.3-08): 501 records copied, 0 missing, failback 52–177 ms;
- no acknowledged write lost.

Added 2026-12-03 (merged rebuild), local three-server store, 20 runs each of the three failback cluster tests:
- ready 2,000 ms (the compressed stable period) after the copy completed, never sooner;
- a non-supervisor refused and audited (`FAILBACK_REFUSED NOT_SUPERVISOR`); nothing moved;
- a session opened while the primary was away valid on it before and after failback;
- primary lost at the moment of an accepted failback: aborted **1,044–1,050 ms** after it started; the active core never stopped serving and kept writing;
- primary serving 68–185 ms after the failback was accepted.

Four planted bugs (anyone may approve; no abort; sessions not restored; no stable period) each failed the tests.

The harness's TC-4.3-08 passes against real services; it ran only on the simulator before.

**On the console (C-7, #378).** The core serves a CORE FAILOVER panel on its console (`GET /failover`): its role, whether it is the primary, and FAILBACK READY from `Node::peer_resynced`. A shift supervisor's card (organisational unit `supervisor`, passed to the core as `ATC_SHIFT_SUPERVISOR`) is shown two single-action buttons: FAIL OVER NOW (`POST /failover/now`, `Node::request_fail_over_now`) and APPROVE FAILBACK (`POST /failover/failback`, `Node::failback`), enabled only when the core would accept them. Every request reaches the core, which checks the role itself: a request from any other card is refused `NOT_SUPERVISOR` and audited under that card holder's name (`FAIL_OVER_REFUSED …` / `FAILBACK_REFUSED …`). "Fail over now" from the console is also refused at once when this core is not active (`NOT_ACTIVE`) or a hand-over is under way (`HANDOVER_IN_PROGRESS`), and otherwise waits for the loop's decision (`NO_OTHER_CORE` stays the loop's), so the supervisor sees the reason.

## Never hand over to a core that is down (found with CORE-5)

Testing CORE-5 showed that 12 s into a site outage, the surviving core went DEGRADED (a store server lost for more than 5 s, CORE-2) and handed over to the core that was down. The screen went unserved for about 550 ms and writes paused for about 1.6 s, until it took the lease back.

Both cores share one store, so handing over cannot make the other core better off. A core now hands over (for DEGRADED, a predicted failure, or "Fail over now") only if it heard the other core within the last 500 ms. Otherwise it stays active, logs `core_handover_held` (`NO_OTHER_CORE`), and the DEGRADED alert stands. "Fail over now" with no other core running is refused and audited (`FAIL_OVER_REFUSED NO_OTHER_CORE`). The cluster test `a_long_site_outage_never_hands_over_to_a_core_that_is_down` holds this.

## Never fail back automatically (#415)

A cut-and-restore test of the primary's site (#415) found the secondary handing the lease to the primary with nobody's approval. Core B was active (the primary standing by, as in the C-7 test) when core A's site was cut. Restored 5 s later, A's store server was back but not yet current, so B's "store server lost > 5 s" rule (CORE-2) still fired after the restore (20–130 ms after it in the failing runs, up to 470 ms in others). When A's core had already restarted and been heard, B handed over to it: A was writing 160–310 ms after the restore, with no supervisor's approval and no stable period (its copy had been complete for 140–290 ms, against the 60 s rule). Seen in 3 of 7 runs at a 5 s delay; never when A's site was cut while A was active (13 delays from 0 to 6 s), because B's 5 s count then starts only once B holds the lease.

When the active core is not the primary, the only core it can hand over to is the primary, and that is a failback. An automatic trigger (DEGRADED, or a predicted failure) on that core no longer hands over: it stays active, logs `core_handover_held` (`FAILBACK_NEEDS_APPROVAL`), and the DEGRADED alert stands. The supervisor can then approve the failback through the checks of CORE-5 (resynced, stable, fresh). The primary still hands over automatically to the secondary as before.

**"Fail over now" on the secondary (#449).** On the secondary, "Fail over now" also goes to the primary, so it is a failback too. It is refused, and audited, with the CORE-5 refusal `PRIMARY_NOT_RESYNCED` until the primary is failback ready (`NO_OTHER_CORE` while the primary is not heard at all). The console does not offer it until then (`fail_over_now` false; the panel's failback line says why). Once accepted, it is carried out as a failback (`core_failback_started`; it aborts and stays active if the primary does not take over within 1 s). On the primary, "Fail over now" is unchanged. Cluster test `fail_over_now_on_the_secondary_waits_for_the_primary_to_be_failback_ready`. The cluster test `a_primary_site_cut_and_restored_never_fails_back_without_approval` holds this (50 runs at the failing delay).

## Consequences

- Edges and consoles must know both cores' addresses (already true for edges via `connect_cluster`).
- Buffered writes are bounded in memory (proposed: 10,000 or 30 s, whichever first); past that the core refuses new writes with a P1 rather than drop any.
- The predictive trigger (CORE-4) and controlled failback (CORE-5) use the same lease and the same orderly handover.
- Failback is never automatic: an operator asks for it, and it waits for the primary's copy.

## Product Owner review

- [ ] Serve on 500 ms heartbeat silence; write only on the confirmed lease
- [ ] "Failover in progress — writes paused" Caution while the lease is pending
- [ ] Write buffer limit: 10,000 writes or 30 s, then refuse with a P1
- [ ] Failback only on an operator's request, once the primary's copy is complete (CORE-5)
- [ ] A degraded core with no other core running stays active instead of handing over
- [ ] A degraded (or predicted-failing) secondary never hands back to the primary on its own; failback stays the supervisor's decision (#415)
