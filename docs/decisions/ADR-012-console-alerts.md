# ADR-012 — Console alerts: tiers, storms, the one acknowledgment request, and alerting failure

**Story:** C-3 (#215) · **Status:** Accepted for the acknowledgment rule (Product Owner, 2026-11-28, option A); the rest proposed with the PR. · **Date:** 2026-11-28
**Blueprint:** FR-4.2 · **Tests:** TC-G-14, TC-G-15 (`test_c3_alerts_services.py`, on the real edge and console server), `services/edge/src/alerts.rs` unit tests, `console/test/alerts.test.mjs`
(ADR-011 is taken by N-9's edge-capacity record, #291.)

## Context

FR-4.2 asks for tiered alerts an operator can tell apart at a glance and clear with one action, without overload. Until C-3 the console was strictly read-only: one request, `GET /tracks`, and no button anywhere. Clearing an alert needs one request that *sends* something to the node, which loosens that rule. The Product Owner decided how far.

## Decision

```text
  edge events ("alert") ──► alert service (own thread, beats every 100 ms) ──► alert board
                                                                                  │
  display thread (20 Hz) ── reads the board and checks the beat ── frame: "alerting", "alerts"
                                                                                  │
  kiosk ── GET /tracks (mTLS card) ──────────────────────────────────────────────┘
        └─ POST /alerts/<id>/ack  (mTLS card · header X-Nexus-Ack: 1 · no body)
              └─► edge: card holder has an edge session? (VIEW ONLY counts) ─► ALLOW / DENY
                                                         every decision audited: ALERT_ACK
```

| | Rule | Why |
|---|---|---|
| Tiers | Advisory ● blue, 1 soft beep · Caution ▲ amber, 2 beeps · Warning ⬣ red, 3 high beeps, repeated every 4 s until acknowledged. "Critical" is shown as Warning; an unknown level is shown as Warning | Colour is never the only sign: symbol and word differ too. Nothing unknown is quieter than something known |
| Storms (TC-G-15) | Alerts with the same tier, priority and wording (numbers aside) are one line with a count. P1 first, then Warning, Caution, Advisory; unacknowledged before acknowledged; newest first. Nothing is dropped and every alert is counted | Example from the test: 641 alerts became 3 lines, the P1 on top |
| Acknowledgment (PO option A) | One click. Any card holder **with an edge session, VIEW ONLY included**: acknowledging means "seen", not control. The same session still gets DENY for any control action (tested) | An operator on an isolated edge must still be able to clear alerts; under option B that would need a supervisor co-sign |
| Whose name | The card's: the client certificate's common name from the mTLS handshake. Nothing in the request can name anyone (tested) | The audit record must say who, truthfully |
| What it changes | The line is marked "seen by <name>" and dimmed; it stays listed. A new alert on that line makes it unacknowledged again | Nothing new is ever hidden behind an old acknowledgment |
| Audit | Every acknowledgment, ALLOW or DENY, is a `security.audit.v1` record with action `ALERT_ACK` and the operator's name | Story: "every acknowledgment is audited with the operator's name" |
| The request itself | `POST /alerts/<id>/ack` only: decimal id, no body, header `X-Nexus-Ack: 1` (a browser form cannot set it; the page already has `form-action 'none'`). Any other POST, and any other method, is refused as before | The one write is as narrow as it can be |
| Alerting failure (TC-G-14) | The alert service beats every 100 ms. The display thread, a separate path, marks the frame `"alerting":"FAILED"` after 1 s with no beat; the console shows "ALERTING FAILED · alerts may not be shown" in the header. Alerts raised meanwhile wait and arrive, P1 on top, when the service is back | The operator learns alerting is down from something other than alerting |
| Sound | Browsers play sound only after a click or key, so the header says "SOUND OFF · click to enable" until then | Said, not assumed |

## Before and after (the access rule)

```diff
- Read-only. The only request is GET /tracks; there is no button, form or command anywhere.
+ Read-only, with one exception: POST /alerts/<id>/ack, approved by the Product Owner on
+ 2026-11-28 (option A). It changes no track, setting or control.
```

`test_c2_console_services.py::test_the_console_offers_no_control` now checks for exactly two requests in the console code: `GET /tracks` and the acknowledgment.

## Consequences

- The console sends one kind of write. It is checked by the node, not the browser, and audited.
- The alert board lives for the life of the edge process. With grouping, a storm adds a count, not lines. Persisting alerts across a restart is not in C-3's scope.
- The operator sign-off parts of TC-G-14 and TC-G-15 stay with the tester (hybrid cases).
