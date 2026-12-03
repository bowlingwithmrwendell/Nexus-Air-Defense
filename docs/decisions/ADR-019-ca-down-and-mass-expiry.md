# ADR-019 — CA down or mass expiry: renew early, spread, retry, warn; never loosen

**Story:** HZ-2 (#380) · **Status:** Proposed (built; numbers for Product Owner review) · **Date:** 2026-12-03
**Blueprint:** FR-3.2 · **Builds on:** ADR-006 (78-hour revocation lists), ADR-012 (alert tiers) · **Tests:** `crates/cert-renewal/tests/tc_g_05.rs`, `test-harness/tests/test_hz2_ca_down.py` (TC-G-05)
**Rules applied:** strict access by default · fail closed · any change that would weaken an access rule goes to the Product Owner first (none here)

## The problem

Cards and service certificates come from one CA (FreeIPA). If the CA is down when they need renewing, or many were issued together and expire the same day, everyone could be locked out at once. The tempting fix, accepting a certificate "a bit past expiry while the CA is down", is exactly what this design refuses.

## Decision

```text
 expiry ─ 30 d ──────── 23 d ── 21 d ──────── 14 d ─────── 7 d ────── 2 d ────── 0
          │ renewal starts │      │ ADVISORY    │ CAUTION    │ WARNING  │ WARNING P1 │ expired:
          │ spread by id   │      │ not renewed │            │          │            │ REFUSED
 CA down: retry 1, 2, 4 … min, capped at 60 min, jittered (30–60 min), every try logged
          failing 1 h ─► ADVISORY · 24 h ─► CAUTION · 72 h ─► WARNING   (the higher tier wins)
 CA back: one renewal every 6 s (≤ 10 a minute), most urgent first; each new certificate checked
```

| Setting | Value | Why |
|---|---|---|
| Renewal starts | **30 days** before expiry | A month to notice and fix a CA problem |
| Spread | each certificate's start is moved **0–7 days** later, fixed by its id (FNV-1a hash) | A same-day batch reaches the CA over a week, not in one minute. Fixed, so a restart does not move anyone |
| Warnings by time left (not yet renewed) | **21 d** ADVISORY · **14 d** CAUTION · **7 d** WARNING (P2) · **2 d** WARNING **P1** | Normal renewals finish by 23 d, so any warning means something is wrong, with three weeks left |
| Warnings by CA failure | failing **1 h** ADVISORY · **24 h** CAUTION (P3) · **72 h** WARNING (P2) | Repeated failure escalates, whatever the time left |
| Same-day batch | **10 or more** expiring the same UTC day: ADVISORY as soon as the window opens | "Warned in time" even when all is well |
| Retry backoff | **1 min**, doubling, **capped at 60 min**; "equal jitter" (between half and all of the delay) | Never hammers a recovering CA; never waits more than an hour; no two nodes in step |
| One attempt at a time | while the CA is failing, only the most urgent certificate is tried | One probe per retry, not one per certificate |
| After recovery | **6 s** between renewals | 50 certificates in 5 minutes; the CA is not flooded |
| Alerts | one per expiry day, raised only when its tier rises, in the C-3 format (`kind: alert`, `level`, `priority`) | A batch of 50 gives 3–4 alerts, not 150 |

Values are in `Policy::PRODUCTION` (`crates/cert-renewal/src/lib.rs`) and `test-harness/config/targets.yaml` (`cert_renewal`); a test checks they agree. `Policy::validate` refuses a policy whose renewals would start after the first warning, or whose backoff cap is longer than the first escalation.

## Nothing loosened

- **The card check decides, unchanged.** Renewal never decides whether a certificate is accepted; `TrustStore::check_card_for` does, with no new argument and no new path. There is no grace period, no setting that extends a certificate, nothing cached. One second after expiry, a certificate is refused while the CA is down exactly as at any other time (tested).
- **A revoked certificate is never renewed.** The current certificate is checked before the CA is asked; revoked means set aside and logged.
- **No list, no renewal.** If the revocation list has run out (ADR-006), nobody can say the certificate is not revoked, so it is not renewed; it is retried with the same backoff.
- **What comes back is checked before use.** The new certificate must pass the same card check, name the same holder and role, and last longer. Anything else (another issuer, another holder, not longer) is not installed; the old one stays, a WARNING is raised, and a person must look.
- **The CA saying no is not retried automatically.** A refusal stops renewal for that certificate and raises a WARNING (fail closed).
- **An expired certificate is not renewed automatically.** It is refused until a person re-issues it; one WARNING P1 per expiry day.

## Where it is built, and what is not yet

| Part | Status |
|---|---|
| `nexus-cert-renewal` (library): policy, schedule, backoff, alerts, checks | Built and tested |
| `nexus-renewal-drill`: the library on a virtual clock with a simulated CA that can be blocked, for the services harness | Built. No certificate, key or network |
| Reference model `test-harness/nexus_harness/sim/renewal.py` | Built; agrees with the Rust code event for event |
| Talking to FreeIPA (certmonger or its API) and running the renewer in the core and edges | **Not in HZ-2.** The `CertificateAuthority` trait is the seam; a later story wires it |
| Showing the alerts on the console | Uses the C-3 alert format; wiring to the edge's alert board comes with the service integration |

## Proof

- `crates/cert-renewal/tests/tc_g_05.rs`: real cards from the test CA and the real card check, time-compressed (policy days become hours, as ADR-011): CA blocked then back (no lockout); CA blocked throughout (all refused one second after expiry); bad certificate returned (three kinds, none installed); stale revocation list (CA never asked).
- `test-harness/tests/test_hz2_ca_down.py`, TC-G-05: 50 certificates expiring the same day, CA blocked for 20 days, three runs; CA never back; CA healthy (spread over 5+ days). On `--target=services` the same tests run the Rust drill, and the drill and the model must agree event for event.
