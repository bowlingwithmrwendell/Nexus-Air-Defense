# ADR-010 — Edge N+1 standby: heartbeats, takeover and state replication

**Stories:** N-7 (#209), N-8 (#210) · **Status:** Proposed. Awaiting human review of the attestation path (G-2 R-2). · **Date:** 2026-11-28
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
   - **"Arrived" means when the kernel received it (#457).** Each heartbeat carries the kernel's arrival time (`SO_TIMESTAMPNS`). Before the detector decides anything, the standby reads every heartbeat already waiting in its socket.
     - Before this, a standby whose own thread was held up for about 170 ms (VM steal, a loaded host) took the queued heartbeats for silence and fenced a healthy primary: 10 times in 10, paused 200 or 400 ms. Now: 0 in 15.
     - A primary that is really silent is declared failed at the same time as before: nothing arrives to read. A primary that dies while the standby is held up is taken over as soon as the standby runs again.
     - Where the kernel gives no timestamp, the receive time is used, as before, and the host says so (`heartbeat_rx_stamp`). This is the edge's only `unsafe` code: two libc calls, in `services/edge/src/hb_rx.rs`.
     - Still open: if **both** hosts are paused together, which wakes first decides (2 of 5 at 200 ms took over on one shared test VM). In the field the two hosts are separate machines.

4. **State replication by input, not by snapshot.** The primary forwards every ASTERIX block it takes in and every 5 ms tick, in order, as signed frames numbered from 1. The standby runs the same code on the same inputs and discards the events they raise, because those were the primary's to raise.
   - The result is bit-identical tracks (tested, including going stale on the primary's ticks).
   - A frame that is missing, repeated, moved or forged stops the stream with an audit and a Warning. The standby never skips a frame.
   - A primary whose queue fills (65,536 frames) says so and stops replicating.

5. **Catch-up before takeover.** Each heartbeat carries the number of frames sent. On takeover the standby waits up to 20 ms to hold them all; if any are missing, it raises `replication_gap` with a Warning.
   - **What replication cannot save (HZ-5, #459).** Replication is asynchronous. Inputs the primary has accepted but not yet replicated are lost when it dies: it cannot sign them once its key store has failed, and it cannot send them after a power loss. The standby takes over the sensors, and the next report corrects the track. Measured under load (2 busy cores, 50 runs): with the key store pulled, the new primary was one report behind once; with the primary fenced after missed heartbeats, it never was.

6. **Virtual IP (simulated).** The virtual IP is a file both hosts reach, replaced atomically. The last claim wins, as with a gratuitous ARP.
   - Only the host that is primary *and* holds the address takes sensor input; others refuse with `NOT_VIP_OWNER`.
   - A primary that sees the address taken stands down ("deposed").
   - N-8 adds fencing out of band (item 9).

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

## N-8 (#210): fencing and controlled return

```text
  standby decides the primary failed ─► BMC: power off the primary ─► "off, fenced" ─► claim VIP
                                         no answer in 60 ms, or "could not" ─► no takeover, P1
  fenced host started again ─► finds itself on the fence list ─► vip_claim_rejected; does nothing
  re-admission, a person's step:
     host boots as a candidate (still fenced) ─► its attestation passes? ─► person clears the fence
       ─► the primary takes it: snapshot of the whole state, then the live inputs ─► standby only
  standby itself unhealthy when the primary fails ─► takeover_refused, P1, health DEGRADED to the core
```

9. **Fence first, always.**
   - The standby asks the site's BMC to power the failed primary off, and waits up to 60 ms for the answer.
   - The VIP is claimed only after the BMC has said "off, fenced". If the BMC says no or doesn't answer, there is no takeover and a P1 goes out: two primaries would be worse than a gap.
   - Measured: the fence adds 1–3 ms to the takeover.
10. **The fence list belongs to the BMC.**
    - Only the BMC writes the list. In the harness, the person at the BMC console is the only one who clears it.
    - A fenced host refuses to act on its own, and the virtual IP refuses its claim (like a switch port shut by the fence). That is two separate checks.
11. **Controlled return** happens in three audited steps, each naming the person:
    1. `readmit_check` on the returning host. It must pass attestation, and a hardware fault stays with the host across a power cycle.
    2. The person clears the fence.
    3. `accept_standby` on the primary, then `join_as_standby` on the host.

    The host never comes back as primary.
12. **Snapshot.** A standby that joins a running primary first gets the tracker's whole state, every number stored as its bits. The live inputs follow, in the same signed and numbered stream.
    - A snapshot is accepted only as frame 1.
    - The returned host's tracks match the primary's exactly (tested). If the primary then fails, the returned host takes over with the same track IDs (tested).
    - Ingest statistics (the counts) restart on a returned host; sensor liveness carries over.
13. **No healthy standby.** A standby that fails attestation or is DEGRADED does not take the site. It raises a P1 to the shift supervisors and site engineering, and sends the core a DEGRADED health report at once.

Simulated here: the BMC (the harness kills the host's process) and its fence list. Real BMC/IPMI control, with its own credentials from the key store, comes with deployment.

## Not in this story

- TC-4.2-07's last check, the track update rate, needs baseline traffic on the services target (N-9). Re-admission itself is tested here.
- The 5,000-track TC-4.2-05 run is N-9. Continuity at 25 tracks with live input is tested here.
- In CI the harness step has no key store PIN, so these tests skip there with the reason named. Adding the PIN to that step is an open Product Owner decision; the same applies to N-4 and N-5.

## Review

- [ ] Attestation path reviewed by a human (G-2 R-2): `fault("fail_attestation")`, `take_over`, `readmit_check` in `services/edge/src/cluster.rs`
- [ ] Fence before takeover, and no takeover without a fence (N-8)
- [ ] Heartbeat key label and ceremony step accepted (ADR-008)
