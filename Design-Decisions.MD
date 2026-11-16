# Nexus Air Defense — Design Decisions

**Status: APPROVED — folded into [`Architecture.MD`](Architecture.MD).** DD-01 is in Section 1 (Design Principle: Strict Access by Default) and 4.1, DD-02 in 4.3, DD-03 in 4.1, and DD-04 in the new 4.5. This file keeps the reasoning and pass/fail checks behind each decision. If the two ever differ, `Architecture.MD` wins.

The failover test harness found four situations the blueprint does not settle. Each one is recorded in the harness as a TBD case (reported as `xfail`) until the intended behavior is decided. This file records the decided behavior, with numbers the harness can check.

| ID | Gap found on the simulator | Decision (one line) |
|---|---|---|
| DD-01 / TC-G-01 | An isolated edge accepts a credential revoked at the core | Fail closed: an isolated edge never accepts a login it cannot verify; control needs on-site two-person verification |
| DD-02 / TC-G-07 | A false 0.9 failure score triggers core failover on its own | A score alone never fails over; it needs corroboration or an operator |
| DD-03 / TC-G-09 | 2 s latency at 0 % loss does not trigger islanding | Add a latency trigger: > 250 ms for 1 s islands the edge |
| DD-04 / TC-G-10 | Losing both edge nodes raises a P1, but nothing covers the sensors | Re-home sensors to a paired neighbor site; if that fails, declare a coverage gap |

Numbers still marked *(proposed)* were approved as written; they can change only through change control.

---

## DD-01 — Credential revoked at the core while an edge is isolated (TC-G-01)

**Gap.** Section 4.1 lets an isolated edge keep working on cached directory credentials for up to 4 hours. An isolated edge cannot hear about a revocation made at the core, so a revoked user can keep working there. This conflicts with FR-3.2 (continuous verification).

**Decision: fail closed.** An isolated edge never accepts a login it cannot verify. Air-picture safety is kept by separating *seeing* from *controlling*: tracking and displays never depend on a login, but every control action does.

1. **Revocations travel first.** The core pushes revocations to every edge ahead of telemetry on the backhaul. A connected edge must reject a revoked credential within **≤ 1 s** *(proposed)*.
2. **Replace the 4-hour cached-credential window.** This decision removes the "cached directory credentials (valid up to 4 hours)" clause from 4.1. On islanding, the edge:
   - stops accepting any new login based on cached credentials;
   - immediately ends every remote session and API/RPC token that is not from a console physically at the site;
   - immediately drops **every** on-site console session to read-only, including sessions that were already logged in. No token issued before islanding is honored for control, and nothing is renewed from cache.
3. **Seeing never stops.** Radar tracking, Kalman filtering, telemetry buffering and the local track display keep running with no login required, in **read-only** mode. Dropping to read-only never blanks the air picture.
4. **Controlling requires on-site two-person verification.** While isolated, any control action (track override, classification change, config push, alert acknowledgment beyond read-only) needs a fresh local authentication with **both**:
   - the operator's hardware token (smart card / PIV) checked against the edge's HSM, and
   - a co-sign from a second person with the shift-supervisor role, also on-site with a hardware token.
   Each grant lasts at most **15 min** *(proposed)* and is written to the local WORM log.
5. **On-site revocation.** An on-site supervisor can revoke a credential locally. It takes effect immediately and syncs to the core on reconnect.
6. **Revoke on reconnect.** When the backhaul returns, the edge pulls the revocation list *before* it replays buffered telemetry or accepts any non-local session. Any session of a principal revoked during isolation ends within **≤ 1 s** *(proposed)*.
7. **Audit.** Every isolated-mode login, co-sign and control action is recorded in `security.audit.v1`. Any action by a principal later found to have been revoked is flagged (`threat_indicators: ["REVOKED_WHILE_ISOLATED"]`) and raises a Priority-1 alert to Security Operations.

**Remaining exposure.** No login is cached and no pre-islanding session keeps control. The only path to a control action is a revoked person who is physically on-site, holds a valid hardware token, *and* gets a supervisor to co-sign, for up to 15 minutes at a time. Every such action is logged and flagged on reconnect.

**Pass/fail checks.**

- Revoked while connected → rejected at the edge in ≤ 1 s.
- Edge islands → no new cached-credential login succeeds; remote sessions and API tokens end immediately.
- Edge islands with operators logged in → every session is read-only within ≤ 100 ms *(proposed)*; a control action from a pre-islanding session is denied; track display keeps updating at ≥ 10 Hz.
- Control action while isolated with one person only → denied. With hardware token + supervisor co-sign → allowed for ≤ 15 min and logged.
- Revoked at the core while isolated → cannot log in or act without the two-person check; on reconnect, sessions end in ≤ 1 s, actions flagged, P1 raised.
- Revocation list is applied before telemetry replay or any non-local session.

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

**Rejoin after a cut or lossy link — DECIDED (Product Owner, 2026-11-15): 200 ms.** An edge that islanded because the link was severed or packet loss exceeded 5 % rejoins once the link has been healthy (connected, loss ≤ 5 %) for **200 ms**. The 10 s rule above still applies to latency-triggered islanding. Access is not loosened by a fast rejoin: the revocation list is applied first, and every session stays read-only until the operator signs in again (DD-01, A-7, A-8).

- Link restored and healthy for < 200 ms → stays ISOLATED; for ≥ 200 ms → rejoins, applies revocations, then replays.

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

## Status after approval

1. ✅ Folded into `Architecture.MD` (Section 1 design principle, 4.1, 4.3, new 4.5). Section 4.3 also now defines a **degraded** core: one of three consensus nodes lost for more than 5 s, or write-commit latency above 50 ms for 10 s.
2. ⬜ Turn TC-G-01, G-07, G-09, G-10 from `xfail` into real pass/fail tests, automate TC-4.3-05, and put the confirmed numbers in `test-harness/config/targets.yaml`.
3. ⬜ Update the simulator so it models the new behavior.
