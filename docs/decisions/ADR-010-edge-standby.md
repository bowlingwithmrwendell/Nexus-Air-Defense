# ADR-010 — Edge N+1 standby: heartbeats, takeover and state replication

**Story:** N-7 (#209). N-8 (#210) comes after it. · **Status:** Proposed. Awaiting human review of the attestation path (G-2 R-2). · **Date:** 2026-11-28
**Blueprint:** 4.2 (Regional Edge Cluster N+1 Failover) · **Tests:** TC-4.2-01 to TC-4.2-04 (`test_4_2_n_plus_1.py`, run on the real services) and `test_n7_standby_services.py`

## Context

Each edge site runs two hosts: a primary and a standby (N+1). Blueprint 4.2 requires:
- The standby takes over after 3 missed heartbeats at 50 ms intervals, or after a failed hardware attestation.
- The standby holds the site's virtual IP and sensor input within 150 ms of detecting the failure.
- Track IDs carry on unchanged.
- 2 missed heartbeats only log a warning.

The Sprint 6 Definition of Ready says the virtual IP, heartbeats, power loss and BMC/IPMI are simulated in the harness, not run on real hosts.

## Decision

```text
  host A (primary) ──heartbeat every 50 ms, UDP, HMAC-SHA-384──────► host B (standby)
         │  carries: seq · send time · attestation ok? · replication frames sent so far
         └─every ingest and every tick, in order, TCP, HMAC-SHA-384──► B applies them to its own tracker

  B: 3rd heartbeat missing (due + 20 ms grace)  ─┐
     or a heartbeat that says attestation FAIL  ─┴─► failure_detected
         ─► catch up to the frame count in the last heartbeat (at most 20 ms)
         ─► claim the virtual IP ─► takes sensor input ─► takeover + Warning + audit (EDGE_FAILOVER)
  A, if still running, sees the address taken ─► "deposed": no sensor input, no replication
```

1. **The real thing, twice.** Each host is the normal edge binary (harness build) in its own process. Power loss is a SIGKILL of the primary's process. The pure logic is in `crates/standby` (`nexus-standby`), and `services/edge/src/cluster.rs` runs it on threads.

2. **Signed heartbeats.** Every heartbeat carries an HMAC-SHA-384 tag made inside the key store. The key is `nad-site-<site>-hb-hmac`, a third key at the ADR-008 ceremony; in CI it is generated in the throwaway token.
   - Sequence numbers only go up.
   - A forged, damaged, replayed or foreign heartbeat is refused. It is logged, audited (DENY) and raises at most one Warning a minute, and it does **not** count as the primary being alive.

3. **Counting misses.** A heartbeat due at `last + k × 50 ms` is missed if it has not arrived 20 ms after its due time. The 20 ms grace covers jitter; a heartbeat 10 ms late is not a miss (tested).
   - The detection event is stamped with the due time of the 3rd missed heartbeat. That stamp is how TC-4.2-01 confirms it was the 3rd and not the 2nd or 4th.
   - `observed_ms` records when the standby actually noticed.
   - The 150 ms limit is measured from the due time, so it includes the grace. That is stricter, not looser.

4. **State replication by input, not by snapshot.** The primary forwards every ASTERIX block it takes in and every 5 ms tick, in order, as signed frames numbered from 1. The standby runs the same code on the same inputs and discards the events they raise, because those were the primary's to raise.
   - The result is bit-identical tracks (tested, including going stale on the primary's ticks).
   - A frame that is missing, repeated, moved or forged stops the stream with an audit and a Warning. The standby never skips a frame.
   - A primary whose queue fills (65,536 frames) says so and stops replicating.

5. **Catch-up before takeover.** Each heartbeat carries the number of frames sent. On takeover the standby waits up to 20 ms to hold them all; if any are missing, it raises `replication_gap` with a Warning.

6. **Virtual IP (simulated).** The virtual IP is a file both hosts reach, replaced atomically. The last claim wins, as with a gratuitous ARP.
   - Only the host that is primary *and* holds the address takes sensor input; others refuse with `NOT_VIP_OWNER`.
   - A primary that sees the address taken stands down ("deposed").
   - Fencing it out of band is N-8.

7. **Attestation.**
   - A primary whose attestation fails stands down at once: no input and no replication. It audits `HSM_ATTESTATION_FAILED` (QUARANTINE) and sends a FAIL heartbeat immediately rather than at the next tick; takeover follows in about 1 ms.
   - A standby whose own attestation has failed refuses to take over (`takeover_refused`, STANDBY_UNHEALTHY), because the site must not move to an unhealthy host.
   - In the harness the attestation is a fault switch. On staging it is the E-6 posture check.

8. **One clock.** Both hosts count from one origin (`NAD_CLOCK_ORIGIN_UNIX_MS`), so heartbeat, detection and takeover times compare.

## Measured (local, debug build, 3 runs each)

| | Result | Limit |
|---|---|---|
| Detection after the last heartbeat | 150 ms every run | 3 × 50 ms |
| Takeover after detection: missed heartbeats | 24–25 ms (20 ms of that is the grace) | ≤ 150 ms |
| Takeover after detection: power loss | 25–27 ms | ≤ 150 ms |
| Takeover after the attestation fault | 1 ms | ≤ 150 ms |

## Not in this story

- Fencing the old primary, controlled return and re-admission (TC-4.2-06 to 08) are N-8. The state a re-admitted standby needs (a snapshot, not a replay from input 1) comes with re-admission.
- The 5,000-track TC-4.2-05 run is N-9. Continuity at 25 tracks with live input is tested here.
- In CI the harness step has no key store PIN, so these tests skip there with the reason named. Adding the PIN to that step is an open Product Owner decision; the same applies to N-4 and N-5.

## Review

- [ ] Attestation path reviewed by a human (G-2 R-2): `fault("fail_attestation")`, `take_over` in `services/edge/src/cluster.rs`
- [ ] Heartbeat key label and ceremony step accepted (ADR-008)
