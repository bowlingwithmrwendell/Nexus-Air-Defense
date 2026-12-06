# ADR-021 — Insider with valid credentials: bulk overrides flagged, configuration pushes co-signed

**Story:** HZ-3 (#381; tasks #455, #456) · **Status:** Proposed (built; for Product Owner review) · **Date:** 2026-12-04
**Blueprint:** FR-3.3 (intrusion detection; P1 alarms; WORM security logs) · **Builds on:** ADR-020 (A-11 roles and site scope), A-5a (two-person co-sign), A-9 (WORM log), C-3 (alert tiers), OP-1 (signed configuration) · **Decided:** Q5 (2026-12-02)
**Tests:** `crates/edge-access/src/insider.rs`, `crates/edge-access/tests/insider.rs`, `crates/edge-access/tests/roles.rs`, `test-harness/tests/test_hz3_insider_services.py` (TC-G-16)
**Rules applied:** strict access by default · fail closed · every decision audited · no setting switches a safeguard off

## The problem

A-11 decides **what** each role may do. It cannot see a person who holds a valid role and uses it badly: an operator overriding many tracks in a short time, or an engineer pushing configuration nobody else approved. FR-3.3 asks for such behaviour to be detected, raised as a P1 and kept in the tamper-proof log.

## Decision

```text
 edge control()  ── A-3/A-5a/A-9b session rules ── A-11 role + site ──┐
                                                                      ▼
   track control (TRACK_OVERRIDE, TRACK_RECLASSIFY, ENGAGEMENT_HOLD) ALLOWED
        └─ count per person; ≥ 5 within 10 min (Q5) ─► still ALLOWED, audit flagged
                                                       BULK_TRACK_OVERRIDE; first of the
                                                       burst: P1 to Security Operations and
                                                       ATC Shift Supervisors
   CONFIG_PUSH, role and site allow it
        ├─ config_push() with both cards (pusher + a supervisor, different people,
        │   both signing this configuration's SHA-256 and a single-use challenge) ─► ALLOWED,
        │   audited with both people and both card serials
        └─ anything less ─► DENY CONFIG_PUSH_NOT_COSIGNED + TWO_PERSON_CHECK_FAILED + reason,
                            P1
```

1. **Overrides are flagged, not blocked.** An operator in a busy sector may genuinely need many overrides; blocking them could hurt safety. The audit record of every override at or past the threshold carries `BULK_TRACK_OVERRIDE`. The first one of a burst also raises one P1 (Warning tier, C-3) and says so in the record (`P1_RAISED …`). The P1 is raised again only after the person's count has fallen back under the threshold.
2. **What counts:** allowed actions of A-11's track-control class, except `ALERT_ACK`. Acknowledging means "seen" (C-3) and comes in storms. Refused attempts are already audited as refusals and are not counted.
3. **A configuration push needs both cards, every time.** The co-sign names the configuration (its SHA-256), so a supervisor approves *this* configuration, not "a push". Its signed request has its own `type`, so it can never be presented as an isolated-control grant (A-5a) or the other way round. An A-5a control grant is not a co-sign of a configuration. A push without a valid co-sign is **refused**, flagged and a P1. Someone whose role holds no push at all is refused by A-11 as before, without a P1.
4. **Tuning only through change control.** The two numbers come from a configuration signed with the node's configuration key (`NAD_INSIDER_CONFIG`, verified with the OP-1 mode key, for this node). Bounds: 2–20 overrides, 60–3,600 s; anything outside is not a tuning but switching the check off. No file: Q5's 5 in 600 s. A named file that does not verify, is for another node or is out of bounds: the edge does not start. The thresholds in force, and who signed them, are the first record in the security log (`INSIDER_THRESHOLDS`). The co-sign requirement has no setting.

## Consequences

- **A-11 behaviour change:** `CONFIG_PUSH` through plain `control()` was ALLOW for an engineer at their own site. It is now DENY `CONFIG_PUSH_NOT_COSIGNED` with a P1. A-11's tests were updated to say so.
- Counting is per edge: a person spreading overrides across several edges is counted at each separately. A core-wide count needs the edges' audit streams at the core (A-9b) and is not in this ADR.
- Configuration pushes are only authorised here; applying a pushed configuration is not built yet. When it is, it must go through `config_push()`.

## Product Owner review

- [ ] Bulk overrides flagged and raised (P1), never blocked
- [ ] A configuration push without a co-sign is refused, not only raised (Q5 said "raises a P1")
- [ ] The co-signer of a push is a supervisor (as A-5a), not another engineer
- [ ] Alert acknowledgments do not count as overrides
- [ ] Tuning bounds 2–20 overrides and 60–3,600 s; out of bounds stops the node
