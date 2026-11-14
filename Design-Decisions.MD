# Nexus Air Defense — Design Decisions

**Status: PROPOSED — for review.** Nothing here is part of the blueprint until it is approved and folded into [`Architecture.MD`](Architecture.MD) as Section 4.5.

The failover test harness found four situations the blueprint does not settle. Each one is recorded in the harness as a TBD case (reported as `xfail`) until the intended behavior is decided. This file proposes that behavior, with numbers the harness can check.

| ID | Gap found on the simulator | Proposed decision (one line) |
|---|---|---|
| DD-01 / TC-G-01 | An isolated edge accepts a credential revoked at the core | Bound the exposure: priority revocation push, revoke-on-reconnect in ≤ 1 s, full audit |
| DD-02 / TC-G-07 | A false 0.9 failure score triggers core failover on its own | A score alone never fails over; it needs corroboration or an operator |
| DD-03 / TC-G-09 | 2 s latency at 0 % loss does not trigger islanding | Add a latency trigger: > 250 ms for 1 s islands the edge |
| DD-04 / TC-G-10 | Losing both edge nodes raises a P1, but nothing covers the sensors | Re-home sensors to a paired neighbor site; if that fails, declare a coverage gap |

All numbers marked *(proposed)* are starting values for the team to confirm or change.

---

## DD-01 — Credential revoked at the core while an edge is isolated (TC-G-01)

**Gap.** Section 4.1 lets an isolated edge keep working on cached directory credentials for up to 4 hours. An isolated edge cannot hear about a revocation made at the core, so a revoked user can keep working there. This conflicts with FR-3.2 (continuous verification).

**Decision.**

1. **Revocations travel first.** The core pushes revocations to every edge ahead of telemetry on the backhaul. An edge that is still connected must reject a revoked credential within **≤ 1 s** *(proposed)* of the revocation.
2. **Isolated edges keep working, with limits.** While ISOLATED, the edge accepts only credentials that were valid at the moment it islanded, re-checks them against the last revocation list it received, and issues local tokens no longer than the 15-minute TTL in FR-3.2. The 4-hour cached-credential limit still applies.
3. **On-site revocation.** An on-site shift supervisor can revoke a credential at an isolated edge locally. It takes effect immediately and syncs to the core on reconnect.
4. **Revoke on reconnect.** When the backhaul returns, the edge pulls the revocation list *before* it replays buffered telemetry. Sessions of any principal revoked during isolation end within **≤ 1 s** *(proposed)* of reconnect.
5. **Audit.** Every action a revoked principal took while the edge was isolated is flagged in `security.audit.v1` (`threat_indicators: ["REVOKED_WHILE_ISOLATED"]`), and a Priority-1 alert goes to Security Operations.

**Accepted risk.** A credential revoked at the core *after* the edge islanded stays usable at that edge until reconnect or until its cached credential expires (≤ 4 h), unless revoked locally. Item 5 makes every such action traceable.

**Pass/fail checks.**

- Revoked while connected → rejected at the edge in ≤ 1 s.
- Revoked while isolated → accepted until reconnect; session ends ≤ 1 s after reconnect; actions flagged; P1 raised.
- Revocation list is applied before telemetry replay begins.

---

## DD-02 — False failure score triggers core failover on its own (TC-G-07)

**Gap.** Section 4.3 fails over when the predicted failure score is above 0.85. A single wrong prediction (model error, bad input, tampering) can move every operator session and backhaul tunnel to the other region with nothing actually wrong.

**Decision.**

1. **Hard faults stay automatic.** A site outage or confirmed regional core degradation still triggers failover immediately (RTO ≤ 5 s, unchanged).
2. **A score needs corroboration.** A score above 0.85 triggers automatic failover only if **both** are true:
   - the score stays above 0.85 for **3 consecutive evaluations spanning ≥ 30 s** *(proposed)*, and
   - at least one independent health signal agrees: the core's `system.health.v1` status is DEGRADED, or a metric is past its alarm threshold.
3. **Otherwise, ask a person.** A high score with no corroboration raises a **Caution** alert with a single-action "Fail over now" control (FR-4.2) and does not fail over.
4. **Audit.** Every score-based decision, whether failed over, held for an operator, or ignored, is written to `security.audit.v1` with the score and the corroborating signals.

**Pass/fail checks.**

- Single 0.9 spike with healthy metrics → no failover; Caution alert raised.
- Score > 0.85 for 30 s plus a DEGRADED status → failover, RTO ≤ 5 s.
- Operator presses "Fail over now" → failover, RTO ≤ 5 s.

---

## DD-03 — High latency with no packet loss does not trigger islanding (TC-G-09)

**Gap.** Section 4.1 islands an edge on packet loss > 5 % or a severed link, but says nothing about latency. A backhaul that delivers everything 2 s late does not trigger islanding, so the core's air picture falls seconds behind while the system reports itself healthy. That breaks the ≥ 10 Hz display requirement in FR-4.1.

**Decision.** Add a latency trigger to 4.1. `backhaul_latency_ms` is already in `system.health.v1`.

| Backhaul latency | Edge state | Alert |
|---|---|---|
| ≤ 100 ms | HEALTHY | none |
| 100–250 ms for ≥ 1 s *(proposed)* | DEGRADED | Caution |
| > 250 ms for ≥ 1 s *(proposed)* | ISOLATED (within ≤ 100 ms of the trigger) | Warning |

**Return.** The edge rejoins only after latency stays ≤ 100 ms for **10 s** *(proposed)*, so a flapping link does not bounce it in and out of isolation.

**Pass/fail checks.**

- 2 s latency, 0 % loss → ISOLATED within 1 s + 100 ms.
- 180 ms latency → DEGRADED and Caution, not ISOLATED.
- Latency recovers for < 10 s → stays ISOLATED; for ≥ 10 s → rejoins and replays.

---

## DD-04 — Both edge nodes at a site lost (TC-G-10)

**Gap.** Section 4.2 covers losing one edge node (the standby takes over). If both the primary and the standby are lost, a Priority-1 alert is raised but nothing takes over the site's sensors, and consoles may keep showing stale tracks as if they were current.

**Decision.**

1. **Paired neighbor site.** Each edge site has a designated neighbor site. Its sensors have a secondary feed path to that neighbor over the private backhaul.
2. **Re-home.** When both nodes at a site are lost, the neighbor takes over the site's sensor ingestion within **≤ 2 s** *(proposed)*. Edge processing for those sensors then runs at the neighbor, subject to its capacity under Section 3.4.
3. **If re-homing fails, declare a gap.** If no neighbor can take the feeds within the 2 s limit, the core marks the affected airspace sector **NO COVERAGE** on every console within **≤ 1 s** *(proposed)*, raises a Warning/Critical alert, and stops showing that site's tracks as live. Last-known tracks show as stale and age out.
4. **Audit and alert.** Both outcomes are logged and keep the existing Priority-1 alert to Security Operations and ATC Shift Supervisors.

**Pass/fail checks.**

- Both nodes lost, neighbor healthy → sensor feeds live at the neighbor in ≤ 2 s.
- Both nodes lost, neighbor unavailable → NO COVERAGE shown in ≤ 1 s; no stale tracks shown as live.

---

## After approval

1. Fold the approved decisions into `Architecture.MD`: DD-03 into 4.1, DD-02 into 4.3, DD-01 and DD-04 as new subsections.
2. Turn TC-G-01, G-07, G-09 and G-10 from `xfail` into real pass/fail tests, and put the confirmed numbers in `test-harness/config/targets.yaml`.
3. Update the simulator so it models the new behavior.
