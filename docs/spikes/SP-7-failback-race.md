# SP-7 — Why an approved CORE-5 failback can end with CORE-B still active (#467)

**Spike:** SP-7 (#467) · **Bug:** #466 (TC-4.3-08 fails intermittently) · **Sprint:** 9 · **Time box:** 3 points
**Dev:** Jerald · **Test:** AshokK · **Date:** Dec 8, 2026 · **Status:** answered, fix included in the same PR

## Question

TC-4.3-08 (`test_failback`, services target) failed on main on Dec 6 and on both runs of PR #543 (Dec 6–7), then passed on main. Each time the test found a `core_failover_complete` from CORE-A with `cause: PLANNED_HANDOVER`, yet CORE-B was the active core at the end (`assert ... t.active_core == original`, line 168). How can CORE-A announce the takeover and CORE-B still hold the lease?

## Answer

Two faults together. Neither shows on a quiet machine; a loaded CI runner exposes both.

```text
 time ──►            0 ms           ~150 ms                 1 000 ms           ~1 250 ms
 CORE-B (handing back) FailbackApproved → HANDING_OVER ...... no answer yet → ABORT → ACTIVE, renews lease
 CORE-A (restored)     main loop held up by a store call ─────────────────────► reads its beat queue:
                       beats queue: HANDING_OVER, HANDING_OVER, ..., ACTIVE       • old HANDING_OVER beat → SERVING,
                                                                                    logs core_failover_complete,
                                                                                    claims the lease
                                                                                  • lease still renewed by B for 1 s
                                                                                    → stands down → STANDBY
 Result: complete event from A, active core B  →  TC-4.3-08 line 168 fails
```

1. **The failback gave up after 1 s, even while the primary was alive.** `HANDOVER_WAIT_MS` (1 000 ms) was shared by degraded handovers and failbacks. A failback is never urgent: the core handing back is healthy and keeps serving and holding the lease while it waits. But the restored site's store has just rejoined and may be electing a leader, and CORE-A's main loop waits on store calls. One slow second was enough for CORE-B to abort.
2. **Stale heartbeats were acted on.** CORE-A's loop works through every queued heartbeat in order, however old. After CORE-B had already aborted, CORE-A still met the old `HANDING_OVER` beat, started serving and logged `core_failover_complete` for a handover that had been called off. That is the misleading event the test saw.

Evidence: `failover::tests::sp7_a_stale_handing_over_beat_does_not_start_a_takeover` replays the sequence on the state machine. On the old code it fails with `a 1.25 s old HANDING_OVER beat started a takeover: [StartServing { cause: "PLANNED_HANDOVER" }, ClaimLease]`.

## Fix (included)

| Change | Where |
|---|---|
| A heartbeat older than `HEARTBEAT_SILENCE_MS` (500 ms) when it is read only says the other core was running; it never starts a takeover or a release | `Failover::on_beat_seen_at`, used by the core loop (`node.rs`) |
| A failback waits up to `FAILBACK_WAIT_MS` (5 s) for a restored primary that is still running | `Failover::handover_due` |
| A failback to a primary that has gone silent is still called off after 1 s, as ADR-017 item 8 requires | `Failover::handover_due` |
| Degraded handovers unchanged (release after 1 s) | — |

ADR-017 item 8 updated to match.

## Verified (local, Dec 8)

| Check | Result |
|---|---|
| `nexus-core-state` unit tests (74, including 2 new) | pass |
| Failback cluster tests with a real three-server store (4) | pass; a lost primary still aborts 1 000–1 500 ms after the start |
| TC-4.3-08 against the real services, 5 runs | 5 passed |
| TC-4.3-08 against the real services under full CPU load, 3 runs | 3 passed |
| `cargo fmt`, `cargo clippy --workspace --all-targets -D warnings` | clean |

## Follow-ups

- CI will show over the next runs whether #466 is gone; close it after 10 green rust-ci runs on main.
- Retro action 1 (rust-ci required on main) can now go ahead.
- RH-3 (#374) also hands sensors over and back; apply the same rule: act only on fresh beats.
